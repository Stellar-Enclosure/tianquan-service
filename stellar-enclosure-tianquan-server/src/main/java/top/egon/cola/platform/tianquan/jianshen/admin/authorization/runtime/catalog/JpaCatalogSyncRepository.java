package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import org.springframework.stereotype.Repository;
import top.egon.cola.component.common.id.snowflake.SnowflakeIdGenerator;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncPermission;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/**
 * JPA/native-SQL implementation of {@link CatalogSyncRepository}.
 *
 * <p>Prefers active V16 {@code rbac3_catalog_permission} rows when a matching
 * {@code rbac3_catalog_scope} + enabled {@code rbac3_catalog_producer} exists for the application,
 * and falls back to global {@code rbac3_permission} rows for applications without a catalog scope.</p>
 */
@Repository("jpaCatalogSyncRepository")
public class JpaCatalogSyncRepository implements CatalogSyncRepository {

    private record CatalogScopeHandle(long catalogScopeId, String producerId) { }

    private record ApplicationHandle(long applicationId) { }

    private final EntityManager entityManager;
    private final LongSupplier idGenerator;

    @org.springframework.beans.factory.annotation.Autowired
    public JpaCatalogSyncRepository(EntityManager entityManager) {
        this(entityManager, SnowflakeIdGenerator::nextLongId);
    }

    JpaCatalogSyncRepository(EntityManager entityManager, LongSupplier idGenerator) {
        this.entityManager = Objects.requireNonNull(entityManager, "entityManager");
        this.idGenerator = Objects.requireNonNull(idGenerator, "idGenerator");
    }

    @Override
    public TargetContext resolveTarget(String appCode, String tenantId) {
        Long parsedTenant = parseOptionalPositiveLong(tenantId);
        List<?> scopeRows;
        if (parsedTenant != null) {
            scopeRows = query("""
                    select s.id, p.producer_id
                      from rbac3_catalog_scope s
                      join rbac3_catalog_producer p on p.catalog_scope_id = s.id and p.enabled
                     where s.application_code = :appCode and s.tenant_id = :tenantId and s.status = 'ACTIVE'
                     order by s.id asc, p.producer_id asc
                    """, Map.of("appCode", appCode, "tenantId", parsedTenant))
                    .setMaxResults(1)
                    .getResultList();
        } else {
            scopeRows = query("""
                    select s.id, p.producer_id
                      from rbac3_catalog_scope s
                      join rbac3_catalog_producer p on p.catalog_scope_id = s.id and p.enabled
                     where s.application_code = :appCode and s.status = 'ACTIVE'
                     order by s.id asc, p.producer_id asc
                    """, Map.of("appCode", appCode))
                    .setMaxResults(1)
                    .getResultList();
        }
        if (!scopeRows.isEmpty()) {
            Object[] row = (Object[]) scopeRows.getFirst();
            long scopeId = ((Number) row[0]).longValue();
            String producerId = row[1].toString();
            Map<String, ExistingPermission> existing = new LinkedHashMap<>();
            for (Object entry : query("""
                    select id, permission_code, meaning, governance_state
                      from rbac3_catalog_permission
                     where catalog_scope_id = :scope
                    """, Map.of("scope", scopeId)).getResultList()) {
                Object[] r = (Object[]) entry;
                String code = r[1].toString();
                String meaning = r[2] == null ? "" : r[2].toString();
                existing.put(code, new ExistingPermission(r[0].toString(), code, meaning, meaning, r[3].toString()));
            }
            return new TargetContext(appCode, tenantId, existing, new CatalogScopeHandle(scopeId, producerId));
        }

        List<?> appRows = query("""
                select id
                  from rbac3_application
                 where application_code = :appCode and status = 'ACTIVE'
                 order by id asc
                """, Map.of("appCode", appCode))
                .setMaxResults(1)
                .getResultList();
        if (!appRows.isEmpty()) {
            long applicationId = ((Number) appRows.getFirst()).longValue();
            Map<String, ExistingPermission> existing = new LinkedHashMap<>();
            for (Object entry : query("""
                    select id, permission_code, permission_name, description, status
                      from rbac3_permission
                     where application_id = :applicationId
                    """, Map.of("applicationId", applicationId)).getResultList()) {
                Object[] r = (Object[]) entry;
                String code = r[1].toString();
                String name = r[2] == null ? "" : r[2].toString();
                String description = r[3] == null ? null : r[3].toString();
                existing.put(code, new ExistingPermission(r[0].toString(), code, name, description, r[4].toString()));
            }
            return new TargetContext(appCode, tenantId, existing, new ApplicationHandle(applicationId));
        }

        throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
    }

    @Override
    public void insert(TargetContext target, CatalogSyncPermission permission, String description, String actor, Instant now) {
        long id = idGenerator.getAsLong();
        if (target.handle() instanceof CatalogScopeHandle scope) {
            String meaning = truncate(description != null && !description.isBlank() ? description : permission.name(), 1024);
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("id", id);
            params.put("scope", scope.catalogScopeId());
            params.put("code", permission.code());
            params.put("producer", scope.producerId());
            params.put("meaning", meaning);
            params.put("now", now);
            params.put("actor", actor);
            query("""
                    insert into rbac3_catalog_permission
                        (id, catalog_scope_id, permission_code, owner_producer_id, meaning, governance_state, version, created_at, created_by, updated_at, updated_by)
                    values (:id, :scope, :code, :producer, :meaning, 'ACTIVE', 0, :now, :actor, :now, :actor)
                    """, params).executeUpdate();
            return;
        }
        if (target.handle() instanceof ApplicationHandle app) {
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("id", id);
            params.put("applicationId", app.applicationId());
            params.put("code", permission.code());
            params.put("name", truncate(permission.name(), 200));
            params.put("description", description);
            params.put("now", now);
            params.put("actor", actor);
            query("""
                    insert into rbac3_permission
                        (id, application_id, permission_code, permission_name, risk_level, status, description, version, created_at, created_by, updated_at, updated_by, source_type)
                    values (:id, :applicationId, :code, :name, 'LOW', 'ACTIVE', :description, 0, :now, :actor, :now, :actor, 'CI_REGISTRATION')
                    """, params).executeUpdate();
            return;
        }
        throw new IllegalStateException("Unsupported catalog sync target handle");
    }

    @Override
    public void update(TargetContext target, ExistingPermission existing, CatalogSyncPermission permission,
                       String description, String actor, Instant now) {
        long id = Long.parseLong(existing.id());
        if (target.handle() instanceof CatalogScopeHandle scope) {
            String meaning = truncate(description != null && !description.isBlank() ? description : permission.name(), 1024);
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("scope", scope.catalogScopeId());
            params.put("id", id);
            params.put("meaning", meaning);
            params.put("now", now);
            params.put("actor", actor);
            query("""
                    update rbac3_catalog_permission
                       set meaning = :meaning, version = version + 1, updated_at = :now, updated_by = :actor
                     where catalog_scope_id = :scope and id = :id and governance_state <> 'RETIRED'
                    """, params).executeUpdate();
            return;
        }
        if (target.handle() instanceof ApplicationHandle) {
            Map<String, Object> params = new LinkedHashMap<>();
            params.put("id", id);
            params.put("name", truncate(permission.name(), 200));
            params.put("description", description);
            params.put("now", now);
            params.put("actor", actor);
            query("""
                    update rbac3_permission
                       set permission_name = :name, description = :description, version = version + 1, updated_at = :now, updated_by = :actor
                     where id = :id and status <> 'ARCHIVED'
                    """, params).executeUpdate();
            return;
        }
        throw new IllegalStateException("Unsupported catalog sync target handle");
    }

    private Query query(String sql, Map<String, Object> parameters) {
        Query query = entityManager.createNativeQuery(sql);
        parameters.forEach(query::setParameter);
        return query;
    }

    private static Long parseOptionalPositiveLong(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            long parsed = Long.parseLong(value.trim());
            if (parsed <= 0) {
                throw new IllegalArgumentException("tenantId must be positive");
            }
            return parsed;
        } catch (NumberFormatException invalid) {
            throw new IllegalArgumentException("tenantId must be a numeric identifier", invalid);
        }
    }

    private static String truncate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }
}

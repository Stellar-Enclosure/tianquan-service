package top.egon.cola.platform.tianquan.jianshen.admin.iam.role.service;

import jakarta.persistence.EntityManager;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.business.repository.UserBusinessAccessRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.business.domain.vo.ApplicationCatalogEntry;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.business.repository.DdcCatalogGateway;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * Resolves whether a role's local Application and Tianshu Business are currently usable.
 *
 * <p>The rule is deliberately fail-closed: a missing local scope, missing Business grant,
 * disabled Tianshu record, or Tianshu lookup failure never produces an effective role.</p>
 */
@Slf4j
@Service("roleEligibilityService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public final class RoleEligibilityService {

    private static final ThreadLocal<ProjectionCatalogScope> PROJECTION_SCOPE = new ThreadLocal<>();

    /**
     * Scopes a single live Tianshu application-catalog snapshot to one authorization build so
     * multi-application eligibility checks do not repeat sequential per-application HTTP calls.
     */
    public static <T> T withSingleCatalogSnapshot(Supplier<T> action) {
        Objects.requireNonNull(action, "action");
        ProjectionCatalogScope previous = PROJECTION_SCOPE.get();
        if (previous != null) {
            return action.get();
        }
        PROJECTION_SCOPE.set(new ProjectionCatalogScope());
        try {
            return action.get();
        } finally {
            PROJECTION_SCOPE.remove();
        }
    }

    @NonNull private final EntityManager entityManager;
    @NonNull private final UserBusinessAccessRepository businessAccessStore;
    @NonNull private final DdcCatalogGateway catalog;

    /**
     * Returns whether the local Application is active, has an effective Business grant,
     * and still points to enabled Tianshu Application and Business records.
     */
    public boolean isEffective(
            String tenantId,
            String userId,
            String applicationId,
            Instant at) {
        return resolveEffectiveScope(tenantId, userId, applicationId, at).isPresent();
    }

    /** Propagates infrastructure failures so runtime repair never treats an outage as revoked eligibility. */
    public boolean isEffectiveForProjection(String tenantId, String userId, String applicationId, Instant at) {
        long tenant = Long.parseLong(required(tenantId, "tenantId"));
        long user = Long.parseLong(required(userId, "userId"));
        LocalApplication application = findApplication(tenant, applicationId, Objects.requireNonNull(at, "at"))
                .orElse(null);
        return resolveEffectiveScope(tenant, user, application, at).isPresent();
    }

    /** Loads local admissions for the activation graph together before applying the existing live eligibility rules. */
    public Set<Long> effectiveApplicationIdsForProjection(String tenantId, String userId, Set<Long> applicationIds, Instant at) {
        if (applicationIds.isEmpty()) return Set.of();
        long tenant = Long.parseLong(required(tenantId, "tenantId"));
        long user = Long.parseLong(required(userId, "userId"));
        Instant moment = Objects.requireNonNull(at, "at");
        return findApplications(tenant, applicationIds, moment).stream()
                .map(RoleEligibilityService::application)
                .filter(application -> resolveEffectiveScope(tenant, user, application, moment).isPresent())
                .map(LocalApplication::id)
                .collect(Collectors.toUnmodifiableSet());
    }

    /**
     * Resolves the effective Tianshu Business/Application identity for a local Application.
     */
    public Optional<EffectiveApplicationScope> resolveEffectiveScope(
            String tenantId,
            String userId,
            String applicationId,
            Instant at) {
        try {
            long tenant = Long.parseLong(required(tenantId, "tenantId"));
            long user = Long.parseLong(required(userId, "userId"));
            LocalApplication application = findApplication(
                            tenant, applicationId, Objects.requireNonNull(at, "at"))
                    .orElse(null);
            return resolveEffectiveScope(tenant, user, application, at);
        } catch (RuntimeException unavailableOrInvalid) {
            log.debug("Tianshu eligibility lookup by application ID returned no available result");
            return Optional.empty();
        }
    }

    /** Returns whether an application code currently resolves to an effective scope. */
    public boolean isEffectiveApplicationCode(
            String tenantId,
            String userId,
            String applicationCode,
            Instant at) {
        try {
            long tenant = Long.parseLong(required(tenantId, "tenantId"));
            long user = Long.parseLong(required(userId, "userId"));
            LocalApplication application = findApplicationByCode(
                            tenant, applicationCode, Objects.requireNonNull(at, "at"))
                    .orElse(null);
            return resolveEffectiveScope(tenant, user, application, at).isPresent();
        } catch (RuntimeException unavailableOrInvalid) {
            log.debug("Tianshu eligibility lookup by application code returned no available result");
            return false;
        }
    }

    /** Rejects a role assignment whose Application/Business chain is not effective. */
    public void requireEffectiveRole(
            String tenantId,
            String userId,
            String roleId,
            Instant at) {
        try {
            long tenant = Long.parseLong(required(tenantId, "tenantId"));
            long role = Long.parseLong(required(roleId, "roleId"));
            List<?> result = entityManager.createNativeQuery("""
                            select r.application_id
                              from rbac3_role r
                             where r.tenant_id = :tenantId and r.id = :roleId
                            """)
                    .setParameter("tenantId", tenant)
                    .setParameter("roleId", role)
                    .getResultList();
            if (result.size() != 1
                    || !isEffective(tenantId, userId,
                    Long.toString(number(result.getFirst())), at)) {
                throw new Rbac3RuleViolation("BUSINESS_ACCESS_REQUIRED");
            }
        } catch (Rbac3RuleViolation violation) {
            throw violation;
        } catch (RuntimeException unavailableOrInvalid) {
            throw new Rbac3RuleViolation("BUSINESS_ACCESS_REQUIRED");
        }
    }

    private Optional<LocalApplication> findApplication(
            long tenantId,
            String applicationId,
            Instant at) {
        long id = Long.parseLong(required(applicationId, "applicationId"));
        return findApplications(tenantId, Set.of(id), at).stream().findFirst().map(RoleEligibilityService::application);
    }

    private List<?> findApplications(long tenantId, Set<Long> applicationIds, Instant at) {
        // Binding text preserves a single parameter through JDBC routing, which lacks createArrayOf.
        String applicationIdArray = applicationIds.stream().map(String::valueOf)
                .collect(Collectors.joining(",", "{", "}"));
        return entityManager.createNativeQuery("""
                        select a.id, a.ddc_application_id, a.ddc_business_id, a.status
                          from rbac3_application a
                         where a.id = any(cast(:applicationIds as bigint[]))
                           and exists (
                               select 1
                                 from rbac3_tenant_application ta
                                where ta.application_id = a.id
                                  and ta.tenant_id = :tenantId
                                  and ta.status = 'ACTIVE'
                                  and ta.valid_from <= :at
                                  and (ta.valid_to is null or ta.valid_to > :at)
                           )
                        """)
                .setParameter("tenantId", tenantId)
                .setParameter("applicationIds", applicationIdArray)
                .setParameter("at", at)
                .getResultList();
    }

    private Optional<EffectiveApplicationScope> resolveEffectiveScope(
            long tenantId,
            long userId,
            LocalApplication application,
            Instant at) {
        if (application == null || !"ACTIVE".equals(application.status())) {
            return Optional.empty();
        }
        Instant moment = Objects.requireNonNull(at, "at");
        ProjectionCatalogScope projectionScope = PROJECTION_SCOPE.get();
        Set<String> businesses = projectionScope != null
                ? projectionScope.effectiveBusinessIds(tenantId, userId, moment, businessAccessStore)
                : businessAccessStore.effectiveBusinessIds(tenantId, userId, moment);
        if (!businesses.contains(application.ddcBusinessId())) {
            return Optional.empty();
        }
        ApplicationCatalogEntry ddcApplication = projectionScope != null
                ? projectionScope.application(application.ddcApplicationId(), catalog)
                : catalog.findApplication(application.ddcApplicationId()).orElse(null);
        if (ddcApplication == null
                || !ddcApplication.applicationEnabled()
                || !ddcApplication.businessEnabled()
                || !application.ddcApplicationId().equals(
                ddcApplication.ddcApplicationId())
                || !application.ddcBusinessId().equals(
                ddcApplication.ddcBusinessId())) {
            return Optional.empty();
        }
        return Optional.of(new EffectiveApplicationScope(
                ddcApplication.ddcBusinessId(),
                ddcApplication.bizCode(),
                ddcApplication.ddcApplicationId(),
                ddcApplication.appCode()));
    }

    private Optional<LocalApplication> findApplicationByCode(
            long tenantId,
            String applicationCode,
            Instant at) {
        String code = required(applicationCode, "applicationCode");
        List<?> result = entityManager.createNativeQuery("""
                        select a.id, a.ddc_application_id, a.ddc_business_id, a.status
                          from rbac3_application a
                         where a.application_code = :applicationCode
                           and exists (
                               select 1
                                 from rbac3_tenant_application ta
                                where ta.application_id = a.id
                                  and ta.tenant_id = :tenantId
                                  and ta.status = 'ACTIVE'
                                  and ta.valid_from <= :at
                                  and (ta.valid_to is null or ta.valid_to > :at)
                           )
                        """)
                .setParameter("tenantId", tenantId)
                .setParameter("applicationCode", code)
                .setParameter("at", at)
                .getResultList();
        return result.stream().findFirst().map(RoleEligibilityService::application);
    }

    private static LocalApplication application(Object value) {
        Object[] row = (Object[]) value;
        return new LocalApplication(
                number(row[0]),
                String.valueOf(row[1]),
                String.valueOf(row[2]),
                String.valueOf(row[3]));
    }

    private static long number(Object value) {
        return ((Number) value).longValue();
    }

    private static String required(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required");
        }
        return value.trim();
    }

    private record LocalApplication(
            long id,
            String ddcApplicationId,
            String ddcBusinessId,
            String status) {
    }

    private static final class ProjectionCatalogScope {
        private final Map<BusinessKey, Set<String>> businessesByKey = new HashMap<>();
        private Map<String, ApplicationCatalogEntry> applicationsById;

        Set<String> effectiveBusinessIds(
                long tenantId,
                long userId,
                Instant at,
                UserBusinessAccessRepository store) {
            return businessesByKey.computeIfAbsent(
                    new BusinessKey(tenantId, userId, at),
                    key -> store.effectiveBusinessIds(key.tenantId(), key.userId(), key.at()));
        }

        ApplicationCatalogEntry application(String ddcApplicationId, DdcCatalogGateway catalog) {
            if (applicationsById == null) {
                List<ApplicationCatalogEntry> entries = catalog.listApplications(null, null);
                Map<String, ApplicationCatalogEntry> map = new LinkedHashMap<>();
                if (entries != null) {
                    for (ApplicationCatalogEntry entry : entries) {
                        if (entry != null && entry.ddcApplicationId() != null) {
                            map.putIfAbsent(entry.ddcApplicationId(), entry);
                        }
                    }
                }
                applicationsById = map;
            }
            return applicationsById.get(ddcApplicationId);
        }

        private record BusinessKey(long tenantId, long userId, Instant at) {
        }
    }
}

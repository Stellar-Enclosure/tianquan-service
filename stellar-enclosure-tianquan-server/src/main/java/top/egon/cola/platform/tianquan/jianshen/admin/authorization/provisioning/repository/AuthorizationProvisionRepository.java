package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.repository;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import top.egon.cola.component.common.id.snowflake.SnowflakeIdGenerator;
import top.egon.cola.platform.tianquan.jianshen.admin.audit.domain.dto.AuditCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.application.domain.enums.TenantApplicationStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.application.domain.po.TenantApplicationPO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.business.domain.po.UserBusinessAccessPO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.userrole.domain.enums.UserRoleAssignmentTypeEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.userrole.domain.po.UserRoleAssignmentPO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionReceiptVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.activation.domain.po.UserActiveRolePO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.application.domain.po.ApplicationPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.application.domain.enums.ApplicationStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.registration.catalog.domain.convertor.PermissionCatalogJson;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CanonicalJson;

import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

@Slf4j
@Repository("authorizationProvisionRepository")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Transactional(propagation = Propagation.MANDATORY)
public class AuthorizationProvisionRepository {

    public static final String ACTOR = "tenant-ingress-provisioning";
    private static final String REASON = "Initial tenant ingress application access";
    private static final String EVENT = "TENANT_INGRESS_AUTHORIZATION_PROVISIONED";
    private static final String TARGET_TYPE = "TENANT_INGRESS_BINDING";

    @Qualifier("jpaSharedEM_entityManagerFactory")
    private final EntityManager entityManager;
    private final PermissionCatalogJson json;

    public Optional<AuthorizationProvisionReceiptVO> lockAndReadOriginal(AuthorizationProvisionCommandDTO command) {
        lock("rbac3:ingress:authorization:operation:" + command.changeId() + ":" + command.bindingCode());
        List<?> rows = entityManager.createNativeQuery("""
                        select after_snapshot->>'commandDigest', cast(after_snapshot->'receipt' as text)
                          from rbac3_audit_log
                         where event_type='TENANT_INGRESS_AUTHORIZATION_PROVISIONED'
                           and request_id=:operation and target_id=:binding
                        """).setParameter("operation", command.changeId()).setParameter("binding", command.bindingCode())
                .getResultList();
        if (rows.isEmpty()) return Optional.empty();
        if (rows.size() != 1) throw unavailableReceipt();
        Object[] row = (Object[]) rows.getFirst();
        if (!commandDigest(command).equals(row[0])) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "OPERATION_CONFLICT");
        }
        if (!(row[1] instanceof String contents)) throw unavailableReceipt();
        try {
            var receipt = json.read(contents, AuthorizationProvisionReceiptVO.class);
            if (!receipt.matches(command)) throw unavailableReceipt();
            return Optional.of(receipt);
        } catch (IllegalArgumentException | NullPointerException invalid) {
            throw unavailableReceipt();
        }
    }

    public OriginRolePolicyVO lockAndReadOriginRolePolicy(String tenant, String origin) {
        lock("rbac3:ingress:authorization:origin:" + tenant + ":" + origin);
        List<?> rows = entityManager.createNativeQuery("""
                        select cast(after_snapshot->'initializedApplications' as text),
                               after_snapshot->>'createPolicyProfileDigest'
                          from rbac3_audit_log
                         where event_type='TENANT_INGRESS_AUTHORIZATION_PROVISIONED' and tenant_id=:tenant
                           and after_snapshot->>'originChangeId'=:origin
                        """).setParameter("tenant", Long.parseLong(tenant)).setParameter("origin", origin)
                .getResultList();
        Set<String> initialized = new HashSet<>();
        String profileDigest = null;
        for (Object value : rows) {
            Object[] row = (Object[]) value;
            if (!(row[0] instanceof String contents)) throw unavailableReceipt();
            for (String app : json.strings(contents)) {
                if (!AuthorizationProvisionCommandDTO.supportedApplication(app) || !initialized.add(app)) {
                    throw unavailableReceipt();
                }
            }
            if (row[1] != null) {
                if (!(row[1] instanceof String digest) || !digest.matches("[0-9a-f]{64}")
                        || profileDigest != null && !profileDigest.equals(digest)) {
                    throw unavailableReceipt();
                }
                profileDigest = digest;
            }
        }
        return new OriginRolePolicyVO(initialized, profileDigest);
    }

    public UserPO requireOrCreateMember(long tenant, String subject, Instant now) {
        var existing = entityManager.createQuery("""
                        select u from UserEntity u where u.tenantId=:tenant and u.identitySub=:subject
                        """, UserPO.class)
                .setParameter("tenant", tenant).setParameter("subject", subject)
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if (existing.isEmpty()) {
            var created = new UserPO(SnowflakeIdGenerator.nextLongId(), tenant, subject, UserStatusEnum.ACTIVE, ACTOR, now);
            entityManager.persist(created);
            return created;
        }
        if (existing.size() != 1 || existing.getFirst().getStatus() != UserStatusEnum.ACTIVE) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_MEMBER_CONFLICT");
        }
        return existing.getFirst();
    }

    public void ensureApplicationAccess(UserPO user, long application, String operation, Instant now) {
        long tenant = user.getTenantId();
        var binding = entityManager.find(ApplicationPO.class, application, LockModeType.PESSIMISTIC_READ);
        if (binding == null || binding.getStatus() != ApplicationStatusEnum.ACTIVE || binding.getDdcBusinessId() == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "CATALOG_NOT_READY");
        }
        var applications = entityManager.createQuery("""
                        select a from TenantApplicationEntity a where a.tenantId=:tenant and a.applicationId=:application
                        """, TenantApplicationPO.class)
                .setParameter("tenant", tenant).setParameter("application", application)
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if (applications.isEmpty()) {
            entityManager.persist(new TenantApplicationPO(SnowflakeIdGenerator.nextLongId(), tenant, application,
                    TenantApplicationStatusEnum.ACTIVE, now, null, "SYSTEM", operation, REASON, null, ACTOR, now));
        } else if (applications.size() != 1 || !applications.getFirst().isEffectiveAt(now)) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_APPLICATION_ACCESS_CONFLICT");
        }

        String business = binding.getDdcBusinessId();
        var access = entityManager.createQuery("""
                        select a from UserBusinessAccessEntity a where a.tenantId=:tenant and a.userId=:user
                          and a.ddcBusinessId=:business
                        """, UserBusinessAccessPO.class).setParameter("tenant", tenant)
                .setParameter("user", user.getId()).setParameter("business", business)
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        if (access.isEmpty()) {
            entityManager.persist(new UserBusinessAccessPO(SnowflakeIdGenerator.nextLongId(), tenant, user.getId(),
                    business, now, null, "SYSTEM", operation, REASON, null, ACTOR, now));
        } else if (access.stream().noneMatch(row -> row.isEffective(now))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_BUSINESS_ACCESS_CONFLICT");
        }
        entityManager.flush();
    }

    public void assignInitialRoot(UserPO user, long application, long role, String operation, Instant now) {
        long tenant = user.getTenantId();
        long member = user.getId();
        Number existing = (Number) entityManager.createNativeQuery("""
                        select count(*) from rbac3_user_active_role where tenant_id=:tenant and user_id=:user
                          and application_id=:application
                        """).setParameter("tenant", tenant).setParameter("user", member)
                .setParameter("application", application).getSingleResult();
        if (existing.longValue() != 0) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_ACTIVE_ROLE_CONFLICT");
        }
        long assignment = SnowflakeIdGenerator.nextLongId();
        entityManager.persist(new UserRoleAssignmentPO(assignment, tenant, member, role,
                UserRoleAssignmentTypeEnum.DIRECT, now, null, "BOOTSTRAP", operation, REASON, null, ACTOR, now));
        entityManager.persist(new UserActiveRolePO(tenant, member, application, role, List.of(Long.toString(assignment)), now));
        user.incrementAuthVersion(ACTOR, now);
        entityManager.flush();
    }

    public AuditCommandDTO receiptAuditCommand(AuthorizationProvisionCommandDTO command,
            AuthorizationProvisionReceiptVO receipt, String origin, Map<String, String> initializedTemplates,
            Instant now, String caller) {
        Map<String, Object> evidence = new LinkedHashMap<>();
        evidence.put("commandDigest", commandDigest(command));
        evidence.put("receipt", json.readObject(json.write(receipt)));
        evidence.put("originChangeId", origin);
        evidence.put("initializedApplications", initializedTemplates.keySet().stream().sorted().toList());
        evidence.put("initializedTemplates", initializedTemplates);
        if (command.versionedPolicy() && AuthorizationProvisionCommandDTO.CREATE.equals(command.mode())) {
            evidence.put("createPolicyProfileDigest", command.policyProfileDigest());
        }
        return new AuditCommandDTO(command.identityTenantId(), EVENT, "SUCCESS", "INFO", "SERVICE", caller,
                TARGET_TYPE, command.bindingCode(), null, receipt.outcome(), command.changeId(),
                command.changeId(), Map.of(), evidence, now);
    }

    public void flushReceipt() {
        entityManager.flush();
    }

    private String commandDigest(AuthorizationProvisionCommandDTO command) {
        var canonical = new java.util.TreeMap<>(json.readObject(json.write(command)));
        canonical.put("applications", command.sortedApplications());
        return CanonicalJson.digest(canonical);
    }

    private void lock(String key) {
        entityManager.createNativeQuery("select pg_advisory_xact_lock(hashtextextended(:key, 0))")
                .setParameter("key", key).getSingleResult();
    }

    private static ResponseStatusException unavailableReceipt() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "AUTHORIZATION_RECEIPT_UNAVAILABLE");
    }

    public record OriginRolePolicyVO(Set<String> initializedApplications, String profileDigest) {

        public OriginRolePolicyVO {
            initializedApplications = Set.copyOf(initializedApplications);
        }
    }
}

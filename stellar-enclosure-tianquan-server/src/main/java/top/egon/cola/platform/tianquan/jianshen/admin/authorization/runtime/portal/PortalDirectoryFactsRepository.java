package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import jakarta.persistence.EntityManager;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.repository.InitialAuthorizationContextRepository.InitialAuthorizationContext;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

/** Reads current local Portal eligibility without contacting the logical catalog. */
@Repository
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.portal-directory", name = "enabled", havingValue = "true")
public class PortalDirectoryFactsRepository {
    private final EntityManager entityManager;
    private final DatabaseClock clock;

    public PortalDirectoryFactsRepository(EntityManager entityManager, DatabaseClock clock) {
        this.entityManager = entityManager;
        this.clock = clock;
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Facts read(String tenantId, String subject, Instant credentialExpiry, List<String> applicationCodes) {
        Instant now = requireUnexpired(credentialExpiry);
        var current = subject(tenantId, subject);
        if (current.isEmpty()) {
            return new Facts(now, current, List.of());
        }
        var candidates = candidates(tenantId, current.get().userId(), now, applicationCodes);
        if (candidates.isEmpty()) {
            return new Facts(now, current, candidates);
        }
        var stamps = stamps(tenantId, current.get().userId(), applicationCodes);
        return new Facts(now, current, candidates, stamps, nextTransition(stamps, now));
    }

    /**
     * A stable MVCC dependency set needs no second eligibility JOIN. Changes and scheduled
     * transitions fall back to the original projection in this same repeatable-read snapshot.
     * Versions alone are insufficient: not every admission/revocation writer increments them.
     */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Facts recheck(String tenantId, String subject, Instant credentialExpiry, List<String> applicationCodes,
            Facts before) {
        Instant now = requireUnexpired(credentialExpiry);
        var current = subject(tenantId, subject);
        if (!before.subject().equals(current) || current.isEmpty()) {
            return new Facts(now, current, List.of());
        }
        var stamps = stamps(tenantId, current.get().userId(), applicationCodes);
        if (stamps.equals(before.stamps()) && !now.isBefore(before.observedAt())
                && (before.nextTransition() == null || now.isBefore(before.nextTransition()))) {
            return new Facts(now, current, before.candidates(), stamps, before.nextTransition());
        }
        return new Facts(now, current, candidates(tenantId, current.get().userId(), now, applicationCodes), stamps,
                nextTransition(stamps, now));
    }

    private Instant requireUnexpired(Instant credentialExpiry) {
        Instant now = clock.transactionNow();
        if (!credentialExpiry.isAfter(now)) {
            throw new Rbac3RuleViolation("JWT_EXPIRED");
        }
        return now;
    }

    private Optional<InitialAuthorizationContext> subject(String tenantId, String subject) {
        // Keep active-user and tenant-state existence semantics, without loading either entity.
        List<?> rows = entityManager.createNativeQuery("""
                select u.id, u.auth_version, s.policy_version
                  from rbac3_user u
                  join rbac3_tenant_authorization_state s on s.tenant_id = u.tenant_id
                 where u.tenant_id = :tenantId and u.identity_sub = :subject and u.status = 'ACTIVE'
                """)
                .setParameter("tenantId", Long.parseLong(tenantId)).setParameter("subject", subject)
                .setMaxResults(2).getResultList();
        if (rows.size() > 1) {
            throw new IllegalStateException("duplicate RBAC user identity");
        }
        return rows.stream().map(Object[].class::cast).map(row -> new InitialAuthorizationContext(
                row[0].toString(), ((Number) row[1]).longValue(), ((Number) row[2]).longValue())).findFirst();
    }

    private Set<ChangeStamp> stamps(String tenantId, String userId, List<String> applicationCodes) {
        // PostgreSQL xmin detects even writers that do not touch application versions/timestamps.
        // Independent branches avoid multiplying assignment/admission/access rows as the JOIN does.
        List<?> rows = entityManager.createNativeQuery("""
                select 'assignment', a.id, cast(a.xmin as text), a.valid_from, a.valid_to
                  from rbac3_user_role_assignment a where a.tenant_id = :tenantId and a.user_id = :userId and a.status = 'ACTIVE'
                union all
                select 'access', b.id, cast(b.xmin as text), b.valid_from, b.valid_to
                  from rbac3_user_business_access b where b.tenant_id = :tenantId and b.user_id = :userId and b.status = 'ACTIVE'
                union all
                select 'role', r.id, cast(r.xmin as text), cast(null as timestamptz), cast(null as timestamptz)
                  from rbac3_role r where r.tenant_id = :tenantId and r.status = 'ACTIVE' and r.id in (
                    select role_id from rbac3_user_role_assignment where tenant_id = :tenantId and user_id = :userId and status = 'ACTIVE')
                union all
                select 'application', app.id, cast(app.xmin as text), cast(null as timestamptz), cast(null as timestamptz)
                  from rbac3_application app where app.application_code in (:applicationCodes) and app.status = 'ACTIVE'
                union all
                select 'admission', ta.id, cast(ta.xmin as text), ta.valid_from, ta.valid_to
                  from rbac3_tenant_application ta where ta.tenant_id = :tenantId and ta.status = 'ACTIVE' and ta.application_id in (
                    select id from rbac3_application where application_code in (:applicationCodes))
                """)
                .setParameter("tenantId", Long.parseLong(tenantId)).setParameter("userId", Long.parseLong(userId))
                .setParameter("applicationCodes", applicationCodes).getResultList();
        return rows.stream().map(Object[].class::cast).map(row -> new ChangeStamp((String) row[0], row[1].toString(),
                (String) row[2], instant(row[3]), instant(row[4]))).collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static Instant nextTransition(Set<ChangeStamp> stamps, Instant now) {
        return stamps.stream().flatMap(stamp -> Stream.of(stamp.validFrom(), stamp.validUntil()))
                .filter(time -> time != null && time.isAfter(now)).min(Instant::compareTo).orElse(null);
    }

    private List<Candidate> candidates(String tenantId, String userId, Instant now, List<String> applicationCodes) {
        List<?> rows = entityManager.createNativeQuery("""
                select app.application_code, app.ddc_application_id, app.ddc_business_id,
                       min(least(assignment.valid_to, admission.valid_to, business_access.valid_to))
                  from rbac3_user_role_assignment assignment
                  join rbac3_role granted_role
                    on granted_role.id = assignment.role_id and granted_role.tenant_id = assignment.tenant_id
                  join rbac3_application app on app.id = granted_role.application_id
                  join rbac3_tenant_application admission
                    on admission.tenant_id = assignment.tenant_id and admission.application_id = app.id
                  join rbac3_user_business_access business_access
                    on business_access.tenant_id = assignment.tenant_id and business_access.user_id = assignment.user_id
                   and business_access.ddc_business_id = app.ddc_business_id
                 where assignment.tenant_id = :tenantId and assignment.user_id = :userId
                   and assignment.status = 'ACTIVE' and assignment.valid_from <= :now
                   and (assignment.valid_to is null or assignment.valid_to > :now)
                   and granted_role.status = 'ACTIVE' and app.status = 'ACTIVE'
                   and admission.status = 'ACTIVE' and admission.valid_from <= :now
                   and (admission.valid_to is null or admission.valid_to > :now)
                   and business_access.status = 'ACTIVE' and business_access.valid_from <= :now
                   and (business_access.valid_to is null or business_access.valid_to > :now)
                   and app.application_code in (:applicationCodes)
                 group by app.application_code, app.ddc_application_id, app.ddc_business_id
                 order by app.application_code, app.ddc_application_id, app.ddc_business_id
                """)
                .setParameter("tenantId", Long.parseLong(tenantId))
                .setParameter("userId", Long.parseLong(userId))
                .setParameter("now", now)
                .setParameter("applicationCodes", applicationCodes)
                .getResultList();
        return rows.stream().map(Object[].class::cast).map(row ->
                new Candidate((String) row[0], (String) row[1], (String) row[2], instant(row[3]))).toList();
    }

    private static Instant instant(Object value) {
        return switch (value) {
            case null -> null;
            case Instant instant -> instant;
            case OffsetDateTime offset -> offset.toInstant();
            case Timestamp timestamp -> timestamp.toInstant();
            default -> throw new Rbac3RuleViolation("AUTH_RUNTIME_DIRECTORY_TIME_INVALID");
        };
    }

    public record Facts(Instant observedAt, Optional<InitialAuthorizationContext> subject, List<Candidate> candidates,
            Set<ChangeStamp> stamps, Instant nextTransition) {
        public Facts(Instant observedAt, Optional<InitialAuthorizationContext> subject, List<Candidate> candidates) {
            this(observedAt, subject, candidates, Set.of(), null);
        }
    }

    public record ChangeStamp(String table, String id, String rowVersion, Instant validFrom, Instant validUntil) { }

    public record Candidate(String applicationCode, String ddcApplicationId, String ddcBusinessId, Instant validUntil) { }
}

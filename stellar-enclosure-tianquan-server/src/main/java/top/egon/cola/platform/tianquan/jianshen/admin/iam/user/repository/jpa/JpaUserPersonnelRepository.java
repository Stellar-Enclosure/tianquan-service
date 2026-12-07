package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.jpa;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.persistence.Query;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.component.common.id.snowflake.SnowflakeIdGenerator;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.organization.domain.po.OrgUnitPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.organization.domain.po.UserOrganizationAssignmentPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.position.domain.po.PositionPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.position.domain.po.UserPositionAssignmentPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UserPersonnelQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.UserPersonnelRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.PersonnelOptionsVO;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

@Slf4j
@Repository("jpaUserPersonnelRepository")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
public class JpaUserPersonnelRepository implements UserPersonnelRepository {
    private static final String PERSONNEL = "PERSONNEL";
    private static final String LOCAL_MATCH = """
            (lower(u.identitySub) like :pattern escape '!' or cast(u.id as string) = :term
            or lower(coalesce(u.realName, '')) like :pattern escape '!'
            or lower(coalesce(u.displayName, '')) like :pattern escape '!'
            or lower(coalesce(u.employeeNo, '')) like :pattern escape '!')
            """;
    private static final String ORDER = " order by u.identitySub, u.id";
    private static final String ACTIVE_AT = " and a.status = 'ACTIVE' and a.validFrom <= :now"
            + " and (a.validTo is null or a.validTo > :now)";
    private static final String HAS_CANONICAL_PLACEMENT = """
            exists (select placement.id from UserOrganizationAssignmentEntity placement
                    where placement.tenantId = u.tenantId and placement.userId = u.id
                      and placement.sourceType = 'PERSONNEL' and placement.sourceId like 'DEPARTMENT:%'
                      and placement.status = 'ACTIVE' and placement.validFrom <= :now
                      and (placement.validTo is null or placement.validTo > :now))
            """;
    private static final List<String> ORG_RELATIONS = List.of(
            "UserOrganizationAssignmentEntity", "UserPositionAssignmentEntity", "UserPositionSnapshotEntity");

    @Qualifier("jpaSharedEM_entityManagerFactory")
    private final EntityManager entityManager;

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    @Override
    public LocalPageVO local(long tenant, UserPersonnelQueryDTO filter,
                            int offset, int limit, Instant now) {
        var predicates = predicates(filter);
        if (filter.keyword() != null) predicates += " and " + LOCAL_MATCH;
        var count = entityManager.createQuery("select count(u) from UserEntity u" + predicates, Long.class);
        bind(count, tenant, filter, now);
        long total = count.getSingleResult();
        if (offset >= total || limit == 0) return new LocalPageVO(List.of(), total);
        var page = entityManager.createQuery("select u from UserEntity u" + predicates + ORDER, UserPO.class);
        bind(page, tenant, filter, now);
        return new LocalPageVO(page.setFirstResult(offset).setMaxResults(limit).getResultList(), total);
    }

    @Transactional(readOnly = true)
    @Override
    public Map<String, UserPO> matchingRemoteOnly(long tenant, UserPersonnelQueryDTO filter,
                                                   List<String> subjects, Instant now) {
        if (subjects.isEmpty()) return Map.of();
        var query = entityManager.createQuery("select u from UserEntity u" + predicates(filter)
                + " and u.identitySub in :subjects and not " + LOCAL_MATCH, UserPO.class);
        bind(query, tenant, filter, now);
        query.setParameter("subjects", subjects);
        Map<String, UserPO> matches = new HashMap<>();
        query.getResultList().forEach(user -> matches.put(user.getIdentitySub(), user));
        return matches;
    }

    private static String predicates(UserPersonnelQueryDTO filter) {
        var clauses = new ArrayList<String>();
        clauses.add("u.tenantId = :tenant");
        if (filter.status() != null) clauses.add("u.status = :status");
        if (filter.companyId() != null || filter.departmentId() != null) {
            var path = new StringBuilder();
            if (filter.companyId() != null) {
                path.append("""
                         and exists (select c.id from OrgUnitEntity c where c.id = :company and c.tenantId = u.tenantId
                           and c.unitType = 'ORG' and c.status = 'ACTIVE' and c.validFrom <= :now
                           and (c.validTo is null or c.validTo > :now)
                           and (node.id = c.id or locate(concat(c.path, '/'), node.path) = 1))
                         and (not exists (select p.id from UserOrganizationAssignmentEntity p
                           where p.tenantId = u.tenantId and p.userId = u.id and p.sourceType = 'PERSONNEL'
                             and p.sourceId like 'COMPANY:%' and p.status = 'ACTIVE' and p.validFrom <= :now
                             and (p.validTo is null or p.validTo > :now))
                           or exists (select p.id from UserOrganizationAssignmentEntity p
                           where p.tenantId = u.tenantId and p.userId = u.id and p.sourceType = 'PERSONNEL'
                             and p.sourceId like 'COMPANY:%' and p.orgUnitId = :company and p.status = 'ACTIVE'
                             and p.validFrom <= :now and (p.validTo is null or p.validTo > :now)))
                         """);
            }
            if (filter.departmentId() != null) {
                path.append("""
                         and exists (select d.id from OrgUnitEntity d where d.id = :department and d.tenantId = u.tenantId
                           and d.unitType = 'DEPT' and d.status = 'ACTIVE' and d.validFrom <= :now
                           and (d.validTo is null or d.validTo > :now)
                           and (node.id = d.id or locate(concat(d.path, '/'), node.path) = 1))
                         """);
            }
            clauses.add("(" + String.join(" or ", ORG_RELATIONS.stream().map(entity -> """
                    exists (select a.id from %s a, OrgUnitEntity node
                    where a.tenantId = u.tenantId and a.userId = u.id and node.tenantId = a.tenantId
                      and node.id = a.orgUnitId and node.status = 'ACTIVE' and node.validFrom <= :now
                      and (node.validTo is null or node.validTo > :now)%s%s)
                    """.formatted(entity, ACTIVE_AT, path + canonicalOrganization(filter, entity))).toList()) + ")");
        }
        if (filter.orgUnitId() != null) clauses.add(relationPredicate(ORG_RELATIONS, "a.orgUnitId = :orgUnit"));
        if (filter.positionId() != null) {
            String personnel = "exists (select a.id from UserPositionAssignmentEntity a "
                    + "where a.tenantId = u.tenantId and a.userId = u.id and a.positionId = :position "
                    + "and a.sourceType = 'PERSONNEL'" + ACTIVE_AT + ")";
            String legacy = relationPredicate(ORG_RELATIONS.subList(1, ORG_RELATIONS.size()), "a.positionId = :position");
            clauses.add("(" + personnel + " or (not " + HAS_CANONICAL_PLACEMENT + " and " + legacy + "))");
        }
        return " where " + String.join(" and ", clauses);
    }

    private static String canonicalOrganization(UserPersonnelQueryDTO filter, String entity) {
        if (filter.departmentId() == null) return "";
        if (!"UserOrganizationAssignmentEntity".equals(entity)) return " and not " + HAS_CANONICAL_PLACEMENT;
        return " and ((a.sourceType = 'PERSONNEL' and a.sourceId like 'DEPARTMENT:%') or not "
                + HAS_CANONICAL_PLACEMENT + ")";
    }

    private static String relationPredicate(List<String> entities, String predicate) {
        return "(" + String.join(" or ", entities.stream().map(entity ->
                "exists (select a.id from " + entity + " a where a.tenantId = u.tenantId and a.userId = u.id and "
                        + predicate + ACTIVE_AT + ")").toList()) + ")";
    }

    private static void bind(Query query, long tenant, UserPersonnelQueryDTO filter, Instant now) {
        query.setParameter("tenant", tenant);
        if (filter.status() != null) query.setParameter("status", filter.status());
        if (filter.companyId() != null) query.setParameter("company", filter.companyId());
        if (filter.departmentId() != null) query.setParameter("department", filter.departmentId());
        if (filter.orgUnitId() != null) query.setParameter("orgUnit", filter.orgUnitId());
        if (filter.positionId() != null) query.setParameter("position", filter.positionId());
        if (filter.companyId() != null || filter.departmentId() != null || filter.orgUnitId() != null || filter.positionId() != null) {
            query.setParameter("now", now);
        }
        if (filter.keyword() != null) {
            String word = filter.keyword().toLowerCase(Locale.ROOT).replace("!", "!!").replace("%", "!%").replace("_", "!_");
            query.setParameter("pattern", "%" + word + "%").setParameter("term", filter.keyword());
        }
    }

    @Transactional(readOnly = true)
    @Override
    public UserPO requireMember(long tenant, long userId) {
        UserPO row = entityManager.find(UserPO.class, userId);
        if (row == null || !Objects.equals(row.getTenantId(), tenant)) throw new Rbac3RuleViolation("RESOURCE_NOT_FOUND");
        return row;
    }

    @Transactional(readOnly = true)
    @Override
    public Optional<UserPO> findMemberBySubject(long tenant, String subject) {
        return entityManager.createQuery("""
                select u from UserEntity u where u.tenantId = :tenant and u.identitySub = :subject
                """, UserPO.class).setParameter("tenant", tenant).setParameter("subject", subject)
                .getResultList().stream().findFirst();
    }

    @Transactional(readOnly = true)
    @Override
    public PersonnelOptionsVO options(long tenant, Instant now) {
        var organizations = organizations(tenant, now);
        var ids = organizations.stream().map(OrgUnitPO::getId).collect(java.util.stream.Collectors.toSet());
        return new PersonnelOptionsVO(organizations.stream().map(unit ->
                new PersonnelOptionsVO.OrganizationOptionVO(unit.getId().toString(), unit.getUnitType().name(),
                        unit.getName(), text(unit.getParentId()), unit.getPath())).toList(), positions(tenant, now).stream()
                .filter(position -> ids.contains(position.getOrgUnitId()))
                .map(position -> new PersonnelOptionsVO.PositionOptionVO(position.getId().toString(),
                        position.getName(), position.getOrgUnitId().toString())).toList());
    }

    private List<OrgUnitPO> organizations(long tenant, Instant now) {
        return entityManager.createQuery("""
                select a from OrgUnitEntity a where a.tenantId = :tenant
                """ + ACTIVE_AT + " order by a.path, a.id", OrgUnitPO.class)
                .setParameter("tenant", tenant).setParameter("now", now).getResultList();
    }

    private List<PositionPO> positions(long tenant, Instant now) {
        return entityManager.createQuery("""
                select a from PositionEntity a where a.tenantId = :tenant
                """ + ACTIVE_AT + " order by a.name, a.id", PositionPO.class)
                .setParameter("tenant", tenant).setParameter("now", now).getResultList();
    }

    @Transactional(readOnly = true)
    @Override
    public Map<Long, PlacementVO> placements(long tenant, List<Long> userIds,
                                             Instant now) {
        if (userIds.isEmpty()) return Map.of();
        var orgCandidates = entityManager.createQuery("""
                select a.userId, a.orgUnitId, a.sourceType, a.sourceId from UserOrganizationAssignmentEntity a
                where a.tenantId = :tenant and a.userId in :ids
                """ + ACTIVE_AT + " order by a.id", Object[].class).setParameter("tenant", tenant)
                .setParameter("ids", userIds).setParameter("now", now).getResultList();
        var positionCandidates = entityManager.createQuery("""
                select a.userId, a.orgUnitId, a.positionId, a.sourceType from UserPositionAssignmentEntity a
                where a.tenantId = :tenant and a.userId in :ids
                """ + ACTIVE_AT + " order by a.primaryAssignment desc, a.id", Object[].class).setParameter("tenant", tenant)
                .setParameter("ids", userIds).setParameter("now", now).getResultList();
        var snapshots = entityManager.createQuery("""
                select a.userId, a.orgUnitId, a.positionId from UserPositionSnapshotEntity a
                where a.tenantId = :tenant and a.userId in :ids
                """ + ACTIVE_AT + " order by a.primary desc, a.id", Object[].class).setParameter("tenant", tenant)
                .setParameter("ids", userIds).setParameter("now", now).getResultList();
        var roles = entityManager.createQuery("""
                select a.userId, count(a) from UserRoleAssignmentEntity a
                where a.tenantId = :tenant and a.userId in :ids
                """ + ACTIVE_AT + " group by a.userId", Object[].class).setParameter("tenant", tenant)
                .setParameter("ids", userIds).setParameter("now", now).getResultList();
        var nodes = new HashMap<Long, OrgUnitPO>();
        organizations(tenant, now).forEach(unit -> nodes.put(unit.getId(), unit));
        var availablePositions = new HashMap<Long, PositionPO>();
        positions(tenant, now).forEach(position -> availablePositions.put(position.getId(), position));

        var companyByUser = new HashMap<Long, OrgUnitPO>();
        var departmentByUser = new HashMap<Long, OrgUnitPO>();
        var canonicalDepartments = new java.util.HashSet<Long>();
        var primaryPositions = new HashMap<Long, PositionPO>();
        var legacyPositions = new HashMap<Long, PositionPO>();
        for (Object[] assignment : orgCandidates) {
            long user = (Long) assignment[0];
            OrgUnitPO node = nodes.get((Long) assignment[1]);
            if (node == null) continue;
            if (PERSONNEL.equals(assignment[2])) {
                if (((String) assignment[3]).startsWith("COMPANY:")) companyByUser.put(user, node);
                if (((String) assignment[3]).startsWith("DEPARTMENT:")) {
                    departmentByUser.put(user, node);
                    canonicalDepartments.add(user);
                }
            }
        }
        for (Object[] assignment : positionCandidates) {
            long user = (Long) assignment[0];
            PositionPO position = availablePositions.get((Long) assignment[2]);
            if (position == null || !nodes.containsKey(position.getOrgUnitId())) continue;
            if (PERSONNEL.equals(assignment[3])) primaryPositions.putIfAbsent(user, position);
            else legacyPositions.putIfAbsent(user, position);
        }
        for (Object[] snapshot : snapshots) {
            PositionPO position = availablePositions.get((Long) snapshot[2]);
            if (position != null && nodes.containsKey(position.getOrgUnitId())) {
                legacyPositions.putIfAbsent((Long) snapshot[0], position);
            }
        }
        for (Object[] assignment : orgCandidates) {
            long user = (Long) assignment[0];
            OrgUnitPO node = nodes.get((Long) assignment[1]);
            if (node != null && "DEPT".equals(node.getUnitType().name())) departmentByUser.putIfAbsent(user, node);
            if (node != null && "ORG".equals(node.getUnitType().name())) companyByUser.putIfAbsent(user, node);
        }
        var roleCounts = new HashMap<Long, Long>();
        roles.forEach(row -> roleCounts.put((Long) row[0], (Long) row[1]));
        var result = new LinkedHashMap<Long, PlacementVO>();
        for (Long user : userIds) {
            PositionPO position = primaryPositions.get(user);
            if (position == null && !canonicalDepartments.contains(user)) position = legacyPositions.get(user);
            OrgUnitPO department = departmentByUser.get(user);
            if (department == null && position != null) department = nodes.get(position.getOrgUnitId());
            OrgUnitPO company = companyByUser.get(user);
            if (company == null && department != null) company = parentCompany(department, nodes);
            result.put(user, new PlacementVO(company == null ? null : company.getId().toString(),
                    company == null ? null : company.getName(), department == null ? null : department.getId().toString(),
                    department == null ? null : department.getName(), breadcrumb(department, nodes),
                    position == null ? null : position.getId().toString(), position == null ? null : position.getName(),
                    roleCounts.getOrDefault(user, 0L)));
        }
        return result;
    }

    private static OrgUnitPO parentCompany(OrgUnitPO start, Map<Long, OrgUnitPO> nodes) {
        OrgUnitPO current = start;
        for (int i = 0; i <= 20 && current != null; i++) {
            if ("ORG".equals(current.getUnitType().name())) return current;
            current = nodes.get(current.getParentId());
        }
        return null;
    }

    private static String breadcrumb(OrgUnitPO start, Map<Long, OrgUnitPO> nodes) {
        if (start == null) return null;
        var labels = new ArrayList<String>();
        OrgUnitPO node = start;
        for (int i = 0; i <= 20 && node != null; i++) {
            labels.addFirst(node.getName());
            node = nodes.get(node.getParentId());
        }
        return String.join(" / ", labels);
    }

    @Transactional
    @Override
    public void replacePlacement(long tenant, long member, long companyId,
                                 long departmentId, Long positionId,
                                 String actor, Instant now) {
        OrgUnitPO company = requireOrg(tenant, companyId, "ORG", now);
        OrgUnitPO department = requireOrg(tenant, departmentId, "DEPT", now);
        OrgUnitPO parent = department;
        boolean assigned = false;
        for (int i = 0; i < 20 && parent.getParentId() != null; i++) {
            parent = entityManager.find(OrgUnitPO.class, parent.getParentId(), LockModeType.PESSIMISTIC_READ);
            if (parent == null || !Objects.equals(parent.getTenantId(), tenant) || !valid(parent.getStatus().name(),
                    parent.getValidFrom(), parent.getValidTo(), now)) break;
            if (parent.getId().equals(company.getId())) {
                assigned = true;
                break;
            }
        }
        if (!assigned) throw new Rbac3RuleViolation("REQUEST_INVALID");
        if (positionId != null) {
            PositionPO position = entityManager.find(PositionPO.class, positionId, LockModeType.PESSIMISTIC_READ);
            if (position == null || !Objects.equals(position.getTenantId(), tenant)
                    || !position.getOrgUnitId().equals(departmentId)
                    || !valid(position.getStatus().name(), position.getValidFrom(), position.getValidTo(), now)) {
                throw new Rbac3RuleViolation("REQUEST_INVALID");
            }
        }

        var previousOrganizations = entityManager.createQuery("""
                select a from UserOrganizationAssignmentEntity a where a.tenantId = :tenant and a.userId = :user
                  and a.sourceType = 'PERSONNEL' and a.status = 'ACTIVE'
                """, UserOrganizationAssignmentPO.class).setParameter("tenant", tenant)
                .setParameter("user", member).getResultList();
        writeOrganization(tenant, member, companyId, "COMPANY", actor, now, previousOrganizations);
        writeOrganization(tenant, member, departmentId, "DEPARTMENT", actor, now, previousOrganizations);
        var previousPositions = entityManager.createQuery("""
                select a from UserPositionAssignmentEntity a where a.tenantId = :tenant and a.userId = :user
                  and a.sourceType = 'PERSONNEL' and a.status = 'ACTIVE'
                """, UserPositionAssignmentPO.class).setParameter("tenant", tenant)
                .setParameter("user", member).getResultList();
        boolean alreadyPresent = false;
        for (var row : previousPositions) {
            if (!alreadyPresent && Objects.equals(row.getPositionId(), positionId) && row.getOrgUnitId().equals(departmentId)) {
                alreadyPresent = true;
            } else row.revoke(actor, now);
        }
        if (positionId != null && !alreadyPresent) {
            long assignmentId = SnowflakeIdGenerator.nextLongId();
            entityManager.persist(new UserPositionAssignmentPO(assignmentId, tenant, member,
                    departmentId, positionId, true, now, null, PERSONNEL, "POSITION:" + assignmentId,
                    null, null, actor, now));
        }
    }

    private void writeOrganization(long tenant, long member, long orgId, String kind, String actor, Instant now,
                                   List<UserOrganizationAssignmentPO> previous) {
        boolean alreadyPresent = false;
        for (var row : previous) {
            if (!row.getSourceId().startsWith(kind + ":")) continue;
            if (!alreadyPresent && Objects.equals(row.getOrgUnitId(), orgId)) alreadyPresent = true;
            else row.revoke(actor, now);
        }
        if (!alreadyPresent) {
            long assignmentId = SnowflakeIdGenerator.nextLongId();
            entityManager.persist(new UserOrganizationAssignmentPO(assignmentId, tenant, member, orgId,
                    now, null, PERSONNEL, kind + ":" + assignmentId, null, null, actor, now));
        }
    }

    private OrgUnitPO requireOrg(long tenant, long id, String type, Instant now) {
        OrgUnitPO node = entityManager.find(OrgUnitPO.class, id, LockModeType.PESSIMISTIC_READ);
        if (node == null || !Objects.equals(node.getTenantId(), tenant) || !type.equals(node.getUnitType().name())
                || !valid(node.getStatus().name(), node.getValidFrom(), node.getValidTo(), now)) {
            throw new Rbac3RuleViolation("REQUEST_INVALID");
        }
        return node;
    }

    private static boolean valid(String status, Instant from, Instant to, Instant now) {
        return "ACTIVE".equals(status) && !from.isAfter(now) && (to == null || now.isBefore(to));
    }

    private static String text(Object value) {
        return value == null ? null : value.toString();
    }

}

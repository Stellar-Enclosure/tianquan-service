package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.str;

@Component
public class JdbcPermissionEvaluator {

    public static final String BASE_USER_ROLE_CODE = "BASE_USER";

    private static final Map<String, Integer> SCOPE_RANK = Map.of(
            "ALL", 100,
            "ORG_AND_SUB", 80,
            "ORG", 70,
            "REGION", 65,
            "DEPT_AND_SUB", 60,
            "DEPT", 50,
            "CUSTOM", 40,
            "SELF", 10
    );

    private final JdbcTemplate jdbc;

    public JdbcPermissionEvaluator(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Long findBaseUserRoleId() {
        List<Long> ids = jdbc.queryForList(
                "SELECT id FROM tq_role WHERE deleted = FALSE AND status = 'ACTIVE' AND code = ? ORDER BY id LIMIT 1",
                Long.class, BASE_USER_ROLE_CODE);
        return ids.isEmpty() ? null : ids.getFirst();
    }

    public Set<Long> collectEffectiveRoleIds(ActorContext actor) {
        Set<Long> effectiveRoleIds = new LinkedHashSet<>();
        Map<Long, List<Long>> parentsMap = new HashMap<>();
        for (Map<String, Object> p : jdbc.queryForList("SELECT role_id, parent_role_id FROM tq_role_inheritance")) {
            parentsMap.computeIfAbsent(((Number) p.get("role_id")).longValue(), k -> new ArrayList<>())
                    .add(((Number) p.get("parent_role_id")).longValue());
        }
        if (actor.staffId() != null) {
            for (Map<String, Object> r : jdbc.queryForList(
                    "SELECT r.id FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id "
                            + "WHERE sr.staff_id = ? AND r.deleted = FALSE AND r.status = 'ACTIVE'",
                    actor.staffId())) {
                long rid = ((Number) r.get("id")).longValue();
                effectiveRoleIds.add(rid);
                effectiveRoleIds.addAll(RolePolicy.collectAncestors(rid, parentsMap));
            }
        }
        // Any authenticated user without an explicit staff-role binding still receives BASE_USER baseline
        if (effectiveRoleIds.isEmpty()) {
            Long baseId = findBaseUserRoleId();
            if (baseId != null) {
                effectiveRoleIds.add(baseId);
                effectiveRoleIds.addAll(RolePolicy.collectAncestors(baseId, parentsMap));
            }
        }
        return effectiveRoleIds;
    }

    public boolean hasMenuPermission(ActorContext actor, String menuCode) {
        if (actor.superAdmin()) return true;
        List<Long> menuIds = jdbc.queryForList(
                "SELECT id FROM tq_resource_menu WHERE deleted = FALSE AND code = ? LIMIT 1",
                Long.class, menuCode);
        if (menuIds.isEmpty()) return false;
        long menuId = menuIds.getFirst();
        Set<Long> roleIds = collectEffectiveRoleIds(actor);
        for (Long rid : roleIds) {
            Integer cnt = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM tq_role_menu_grant WHERE role_id = ? AND menu_id = ?",
                    Integer.class, rid, menuId);
            if (cnt != null && cnt > 0) return true;
        }
        return false;
    }

    public boolean hasActionPermission(ActorContext actor, String actionCode) {
        if (actor.superAdmin()) return true;
        List<Long> actionIds = jdbc.queryForList(
                "SELECT id FROM tq_resource_action WHERE deleted = FALSE AND code = ? LIMIT 1",
                Long.class, actionCode);
        if (actionIds.isEmpty()) return false;
        long actionId = actionIds.getFirst();
        Set<Long> roleIds = collectEffectiveRoleIds(actor);
        for (Long rid : roleIds) {
            Integer cnt = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM tq_role_action_grant WHERE role_id = ? AND action_id = ?",
                    Integer.class, rid, actionId);
            if (cnt != null && cnt > 0) return true;
        }
        return false;
    }

    public void requireMenuPermission(ActorContext actor, String menuCode, String message) {
        if (!hasMenuPermission(actor, menuCode)) {
            throw TianquanBizException.forbidden(message);
        }
    }

    public void requireActionPermission(ActorContext actor, String actionCode, String message) {
        if (!hasActionPermission(actor, actionCode)) {
            throw TianquanBizException.forbidden(message);
        }
    }

    public String resolveWidestMenuScope(ActorContext actor, String menuCode) {
        if (actor.superAdmin()) return "ALL";
        List<Long> menuIds = jdbc.queryForList(
                "SELECT id FROM tq_resource_menu WHERE deleted = FALSE AND code = ? LIMIT 1",
                Long.class, menuCode);
        if (menuIds.isEmpty()) return null;
        long menuId = menuIds.getFirst();
        String best = null;
        int bestRank = -1;
        for (Long rid : collectEffectiveRoleIds(actor)) {
            for (Map<String, Object> row : jdbc.queryForList(
                    "SELECT data_scope FROM tq_role_menu_grant WHERE role_id = ? AND menu_id = ?",
                    rid, menuId)) {
                String scope = str(row.get("data_scope"));
                int rank = SCOPE_RANK.getOrDefault(scope, 10);
                if (rank > bestRank) {
                    bestRank = rank;
                    best = scope;
                }
            }
        }
        return best;
    }
}

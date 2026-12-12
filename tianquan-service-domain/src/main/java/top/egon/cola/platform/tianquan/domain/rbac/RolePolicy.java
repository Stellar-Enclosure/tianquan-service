package top.egon.cola.platform.tianquan.domain.rbac;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pure domain policy for RBAC3 tenant isolation (-1 / 0 / tenantId), visibility, and cycle detection.
 */
public final class RolePolicy {

    private RolePolicy() {}

    public static String originType(long tenantId, boolean platformAdmin) {
        if (tenantId == -1L || platformAdmin) return "PLATFORM";
        if (tenantId == 0L) return "PRESET";
        return "CUSTOM";
    }

    public static boolean isRoleVisible(
            ActorContext actor,
            Set<String> subscribedApps,
            long roleTenantId,
            boolean platformAdmin,
            String appCode
    ) {
        if (actor.superAdmin()) {
            if (roleTenantId == -1L) return true;
            if (roleTenantId == 0L) return subscribedApps.contains(appCode);
            return true;
        }
        if (roleTenantId == -1L || platformAdmin) return false;
        if (roleTenantId == 0L) return subscribedApps.contains(appCode);
        return roleTenantId == actor.tenantId()
                && (appCode == null || appCode.isBlank() || subscribedApps.contains(appCode));
    }

    public static Set<Long> collectAncestors(long roleId, Map<Long, List<Long>> parentsByRole) {
        Set<Long> visited = new LinkedHashSet<>();
        Deque<Long> stack = new ArrayDeque<>(parentsByRole.getOrDefault(roleId, List.of()));
        while (!stack.isEmpty()) {
            Long cur = stack.pop();
            if (cur == null || cur == roleId || !visited.add(cur)) {
                continue;
            }
            stack.addAll(parentsByRole.getOrDefault(cur, List.of()));
        }
        return visited;
    }

    public static boolean wouldCycle(long roleId, long candidateParentId, Map<Long, List<Long>> parentsByRole) {
        return roleId == candidateParentId || collectAncestors(candidateParentId, parentsByRole).contains(roleId);
    }
}

package top.egon.cola.platform.tianquan.auth.starter.datascope;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Immutable compiled RBAC3 row-level data scope resolved by Tianquan {@code /api/v1/tianquan/me/data-scope}.
 */
public record TianquanCompiledScopeVO(
        String scope,
        boolean all,
        boolean selfOnly,
        boolean deny,
        List<Long> orgIds,
        List<Long> deptIds
) {
    private static final TianquanCompiledScopeVO ALL =
            new TianquanCompiledScopeVO("ALL", true, false, false, List.of(), List.of());
    private static final TianquanCompiledScopeVO SELF =
            new TianquanCompiledScopeVO("SELF", false, true, false, List.of(), List.of());
    private static final TianquanCompiledScopeVO DENY =
            new TianquanCompiledScopeVO("DENY", false, false, true, List.of(), List.of());

    public TianquanCompiledScopeVO {
        scope = (scope == null || scope.isBlank()) ? (all ? "ALL" : (deny ? "DENY" : "SELF")) : scope.trim().toUpperCase();
        orgIds = normalizeIds(orgIds);
        deptIds = normalizeIds(deptIds);
        if (!all && !deny && orgIds.isEmpty() && deptIds.isEmpty()) {
            selfOnly = true;
        }
    }

    public static TianquanCompiledScopeVO allScope() {
        return ALL;
    }

    public static TianquanCompiledScopeVO selfScope() {
        return SELF;
    }

    public static TianquanCompiledScopeVO denyScope() {
        return DENY;
    }

    public static TianquanCompiledScopeVO of(
            String scope,
            boolean all,
            boolean selfOnly,
            Collection<Long> orgIds,
            Collection<Long> deptIds
    ) {
        if (all) {
            return ALL;
        }
        return new TianquanCompiledScopeVO(
                scope,
                false,
                selfOnly,
                false,
                orgIds == null ? List.of() : List.copyOf(orgIds),
                deptIds == null ? List.of() : List.copyOf(deptIds)
        );
    }

    /**
     * Evaluates whether a candidate row belongs to this compiled scope.
     * Follows Tianquan {@code DataScopePolicy}: every non-DENY scope includes rows created by the actor themselves.
     */
    public boolean matchesRow(
            Long rowOrgId,
            Long rowDeptId,
            Long rowCreateUser,
            String rowCreateUserId,
            Long actorUserId,
            Set<String> actorIdentifiers
    ) {
        if (all) {
            return true;
        }
        if (deny) {
            return false;
        }
        if (actorUserId != null && rowCreateUser != null && actorUserId.equals(rowCreateUser)) {
            return true;
        }
        if (rowCreateUserId != null && !rowCreateUserId.isBlank() && actorIdentifiers != null
                && actorIdentifiers.contains(rowCreateUserId.trim())) {
            return true;
        }
        if (selfOnly) {
            return false;
        }
        if (rowOrgId != null && rowOrgId > 0L && orgIds.contains(rowOrgId)) {
            return true;
        }
        if (rowDeptId != null && rowDeptId > 0L && deptIds.contains(rowDeptId)) {
            return true;
        }
        return false;
    }

    /**
     * Convenience overload for services whose ownership is tracked by {@code (orgId, deptId, createUserId)}.
     */
    public boolean matchesRow(Long rowOrgId, Long rowDeptId, String rowCreator, String actorUsername) {
        Set<String> ids = (actorUsername == null || actorUsername.isBlank())
                ? Set.of()
                : Set.of(actorUsername.trim(), "user:" + actorUsername.trim());
        return matchesRow(rowOrgId, rowDeptId, null, rowCreator, null, ids);
    }

    private static List<Long> normalizeIds(List<Long> raw) {
        if (raw == null || raw.isEmpty()) {
            return List.of();
        }
        LinkedHashSet<Long> dedup = new LinkedHashSet<>();
        for (Long id : raw) {
            if (id != null && id > 0L) {
                dedup.add(id);
            }
        }
        return Collections.unmodifiableList(List.copyOf(dedup));
    }
}

package top.egon.cola.platform.tianquan.facade;

import java.util.List;
import java.util.Map;

/**
 * Compiled RBAC3 data-scope & organizational context for an authenticated actor,
 * consumable by downstream applications such as Yaoguang to enforce SQL-level
 * row and vector data permissions.
 */
public record MeDataScopeView(
        long tenantId,
        String tenantCode,
        boolean superAdmin,
        Long userId,
        Long staffId,
        String username,
        String realName,
        Long orgId,
        Long deptId,
        List<Long> extraDeptIds,
        List<Long> ancestorOrgIds,
        List<Long> ancestorDeptIds,
        List<String> roleCodes,
        List<String> subscribedApps,
        List<String> pageCodes,
        List<String> actionCodes,
        Map<String, CompiledScope> menuScopes,
        Map<String, CompiledScope> actionScopes
) {
    public record CompiledScope(
            String scope,
            boolean all,
            boolean selfOnly,
            List<Long> orgIds,
            List<Long> deptIds
    ) {}
}

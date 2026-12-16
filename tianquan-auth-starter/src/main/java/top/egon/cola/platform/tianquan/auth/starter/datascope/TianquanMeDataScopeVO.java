package top.egon.cola.platform.tianquan.auth.starter.datascope;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Full compiled RBAC3 actor organizational & data-scope snapshot returned by Tianquan
 * {@code GET /api/v1/tianquan/me/data-scope}.
 */
public record TianquanMeDataScopeVO(
        long tenantId,
        String tenantCode,
        boolean superAdmin,
        boolean serviceAccount,
        Long userId,
        Long staffId,
        String username,
        String realName,
        Long orgId,
        Long deptId,
        List<Long> extraDeptIds,
        List<Long> ancestorOrgIds,
        List<Long> ancestorDeptIds,
        Set<String> roleCodes,
        Set<String> subscribedApps,
        Set<String> pageCodes,
        Set<String> actionCodes,
        Map<String, TianquanCompiledScopeVO> menuScopes,
        Map<String, TianquanCompiledScopeVO> actionScopes
) {
    public TianquanMeDataScopeVO {
        tenantCode = tenantCode == null ? "" : tenantCode;
        username = username == null ? "" : username;
        realName = realName == null ? username : realName;
        extraDeptIds = extraDeptIds == null ? List.of() : List.copyOf(extraDeptIds);
        ancestorOrgIds = ancestorOrgIds == null ? List.of() : List.copyOf(ancestorOrgIds);
        ancestorDeptIds = ancestorDeptIds == null ? List.of() : List.copyOf(ancestorDeptIds);
        roleCodes = roleCodes == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(roleCodes));
        subscribedApps = subscribedApps == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(subscribedApps));
        pageCodes = pageCodes == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(pageCodes));
        actionCodes = actionCodes == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(actionCodes));
        menuScopes = menuScopes == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(menuScopes));
        actionScopes = actionScopes == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(actionScopes));
    }

    /**
     * Creates an unrestricted service-to-service (M2M {@code client_credentials}) snapshot scoped to a tenant.
     */
    public static TianquanMeDataScopeVO serviceAll(long tenantId, String tenantCode, String clientId) {
        String name = (clientId == null || clientId.isBlank()) ? "service" : "service:" + clientId.trim();
        return new TianquanMeDataScopeVO(
                tenantId,
                tenantCode == null ? "" : tenantCode,
                true,
                true,
                null,
                null,
                name,
                name,
                0L,
                0L,
                List.of(),
                List.of(),
                List.of(),
                Set.of("SERVICE_ACCOUNT"),
                Set.of(),
                Set.of(),
                Set.of(),
                Map.of(),
                Map.of()
        );
    }

    public boolean hasTenantAdminRole() {
        return superAdmin
                || serviceAccount
                || roleCodes.contains("TENANT_ADMIN")
                || roleCodes.contains("SYSTEM_SUPER_ADMIN");
    }

    public boolean hasApp(String appCode) {
        if (superAdmin || serviceAccount) {
            return true;
        }
        return appCode != null && !appCode.isBlank() && subscribedApps.contains(appCode.trim());
    }

    public boolean hasPage(String menuCode) {
        if (superAdmin || serviceAccount || hasTenantAdminRole()) {
            return true;
        }
        if (menuCode == null || menuCode.isBlank()) {
            return true;
        }
        return pageCodes.contains(menuCode.trim()) || menuScopes.containsKey(menuCode.trim());
    }

    public boolean hasAnyPage(String primary, String... fallbacks) {
        if (superAdmin || serviceAccount || hasTenantAdminRole()) {
            return true;
        }
        if (primary != null && !primary.isBlank() && hasPage(primary)) {
            return true;
        }
        if (fallbacks != null) {
            for (String fb : fallbacks) {
                if (fb != null && !fb.isBlank() && hasPage(fb)) {
                    return true;
                }
            }
        }
        return (primary == null || primary.isBlank()) && (fallbacks == null || fallbacks.length == 0);
    }

    public boolean hasAction(String actionCode) {
        if (superAdmin || serviceAccount || hasTenantAdminRole()) {
            return true;
        }
        if (actionCode == null || actionCode.isBlank()) {
            return true;
        }
        return actionCodes.contains(actionCode.trim()) || actionScopes.containsKey(actionCode.trim());
    }

    public boolean hasAnyAction(String primary, String... fallbacks) {
        if (superAdmin || serviceAccount || hasTenantAdminRole()) {
            return true;
        }
        if (primary != null && !primary.isBlank() && hasAction(primary)) {
            return true;
        }
        if (fallbacks != null) {
            for (String fb : fallbacks) {
                if (fb != null && !fb.isBlank() && hasAction(fb)) {
                    return true;
                }
            }
        }
        return (primary == null || primary.isBlank()) && (fallbacks == null || fallbacks.length == 0);
    }

    /**
     * Resolves the effective query scope for {@code menuCode} (or {@code fallbackMenus}).
     * Checks explicit grants first so even a custom-restricted admin role honors configured scopes;
     * {@code superAdmin} and {@code serviceAccount} always receive {@code ALL}.
     */
    public TianquanCompiledScopeVO resolveMenuScope(String menuCode, String... fallbackMenus) {
        if (superAdmin || serviceAccount) {
            return TianquanCompiledScopeVO.allScope();
        }
        if (menuCode != null && !menuCode.isBlank()) {
            TianquanCompiledScopeVO exact = menuScopes.get(menuCode.trim());
            if (exact != null) {
                return exact;
            }
        }
        if (fallbackMenus != null) {
            for (String fb : fallbackMenus) {
                if (fb != null && !fb.isBlank()) {
                    TianquanCompiledScopeVO found = menuScopes.get(fb.trim());
                    if (found != null) {
                        return found;
                    }
                }
            }
        }
        if (hasTenantAdminRole()) {
            return TianquanCompiledScopeVO.allScope();
        }
        return TianquanCompiledScopeVO.denyScope();
    }

    /**
     * Resolves the effective write/action scope for {@code actionCode} (falling back to {@code menuCode}).
     */
    public TianquanCompiledScopeVO resolveActionScope(
            String actionCode,
            String[] fallbackActions,
            String menuCode,
            String... fallbackMenus
    ) {
        if (superAdmin || serviceAccount) {
            return TianquanCompiledScopeVO.allScope();
        }
        if (actionCode != null && !actionCode.isBlank()) {
            TianquanCompiledScopeVO exact = actionScopes.get(actionCode.trim());
            if (exact != null) {
                return exact;
            }
        }
        if (fallbackActions != null) {
            for (String fb : fallbackActions) {
                if (fb != null && !fb.isBlank()) {
                    TianquanCompiledScopeVO found = actionScopes.get(fb.trim());
                    if (found != null) {
                        return found;
                    }
                }
            }
        }
        boolean actionRequested = (actionCode != null && !actionCode.isBlank())
                || (fallbackActions != null && fallbackActions.length > 0);
        if (actionRequested && !hasTenantAdminRole() && !hasAnyAction(actionCode, fallbackActions)) {
            return TianquanCompiledScopeVO.denyScope();
        }
        return resolveMenuScope(menuCode, fallbackMenus);
    }

    /**
     * Collects all canonical creator identifiers for this actor across services
     * ({@code username}, {@code "user:" + username}, numeric {@code userId}, and optional MDC {@code userId}).
     */
    public Set<String> selfIdentifiers(String mdcUserId) {
        LinkedHashSet<String> ids = new LinkedHashSet<>();
        if (mdcUserId != null && !mdcUserId.isBlank()) {
            ids.add(mdcUserId.trim());
        }
        if (username != null && !username.isBlank()) {
            String u = username.trim();
            ids.add(u);
            ids.add("user:" + u);
        }
        if (userId != null && userId > 0L) {
            ids.add(String.valueOf(userId));
        }
        return Collections.unmodifiableSet(ids);
    }
}

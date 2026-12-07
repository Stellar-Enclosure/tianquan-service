package top.egon.cola.platform.tianquan.core;

import top.egon.cola.platform.tianquan.contract.TianquanMePermissionsResponse;
import top.egon.cola.platform.tianquan.contract.TianquanMenuItem;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.DataScopeDecision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.jianshen.core.decision.DataScopeMerger;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Compiles RBAC3 data scopes and menu catalogs into unified Tianquan permission responses.
 */
public class TianquanScopeCompiler {

    /**
     * Compiles {@link DataScopeDecision} entries into stable, JSON-friendly scope descriptors.
     */
    public Map<String, Object> compileDecisions(Map<String, DataScopeDecision> decisions) {
        if (decisions == null || decisions.isEmpty()) {
            return Map.of();
        }
        Map<String, Object> compiled = new TreeMap<>();
        decisions.forEach((permissionCode, decision) -> {
            if (permissionCode == null || permissionCode.isBlank() || decision == null) {
                return;
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("decision", decision.decision().name());
            entry.put("scopeType", decision.scopeType());
            entry.put("allInTenant", decision.allInTenant());
            entry.put("allowedOrgIds", decision.allowedOrgIds().stream().sorted().toList());
            entry.put("includeOrgDescendants", decision.includeOrgDescendants());
            entry.put("allowedDeptIds", decision.allowedDeptIds().stream().sorted().toList());
            entry.put("includeDeptDescendants", decision.includeDeptDescendants());
            entry.put("allowedUserIds", decision.allowedUserIds().stream().sorted().toList());
            entry.put("includeSelf", decision.includeSelf());
            if (decision.selfUserId() != null) {
                entry.put("selfUserId", decision.selfUserId());
            }
            entry.put("directorySnapshotVersion", decision.directorySnapshotVersion());
            compiled.put(permissionCode, Collections.unmodifiableMap(entry));
        });
        return Collections.unmodifiableMap(compiled);
    }

    /**
     * Compiles merged core {@link DataScopeMerger.NormalizedDataScope} entries into stable JSON-friendly descriptors.
     */
    public Map<String, Object> compileNormalizedScopes(
            Map<String, DataScopeMerger.NormalizedDataScope> normalizedScopes
    ) {
        if (normalizedScopes == null || normalizedScopes.isEmpty()) {
            return Map.of();
        }
        Map<String, Object> compiled = new TreeMap<>();
        normalizedScopes.forEach((permissionCode, scope) -> {
            if (permissionCode == null || permissionCode.isBlank() || scope == null) {
                return;
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("allInTenant", scope.allInTenant());
            Map<String, List<String>> dimensions = new TreeMap<>();
            scope.referencesByDimension().forEach((dimension, refs) ->
                    dimensions.put(dimension, refs.stream().sorted().toList()));
            entry.put("referencesByDimension", Collections.unmodifiableMap(dimensions));
            entry.put("directorySnapshotVersion", scope.directorySnapshotVersion());
            compiled.put(permissionCode, Collections.unmodifiableMap(entry));
        });
        return Collections.unmodifiableMap(compiled);
    }

    /**
     * Filters a menu catalog against effective permission codes, retaining only permitted menus and actions.
     */
    public List<TianquanMenuItem> filterMenus(List<TianquanMenuItem> catalogMenus, Set<String> effectivePermissions) {
        if (catalogMenus == null || catalogMenus.isEmpty()) {
            return List.of();
        }
        Set<String> perms = effectivePermissions == null ? Set.of() : effectivePermissions;
        List<TianquanMenuItem> visible = new ArrayList<>();
        for (TianquanMenuItem item : catalogMenus) {
            if (item == null) {
                continue;
            }
            boolean menuAllowed = item.perm() == null || perms.contains(item.perm());
            List<String> allowedActions = item.actions().stream()
                    .filter(perms::contains)
                    .toList();
            if (menuAllowed || !allowedActions.isEmpty()) {
                visible.add(new TianquanMenuItem(
                        item.code(),
                        item.name(),
                        item.group(),
                        item.route(),
                        item.perm(),
                        allowedActions
                ));
            }
        }
        return List.copyOf(visible);
    }

    /**
     * Compiles a complete {@link TianquanMePermissionsResponse} from an identity and authorization snapshot.
     */
    public TianquanMePermissionsResponse compileMePermissions(
            IdentityPrincipal identity,
            SystemAuthorizationSnapshot snapshot,
            List<TianquanMenuItem> catalogMenus
    ) {
        return compileMePermissions(TianquanPrincipalContext.from(identity, snapshot), catalogMenus);
    }

    /**
     * Compiles a complete {@link TianquanMePermissionsResponse} from a {@link TianquanPrincipalContext}.
     */
    public TianquanMePermissionsResponse compileMePermissions(
            TianquanPrincipalContext context,
            List<TianquanMenuItem> catalogMenus
    ) {
        Objects.requireNonNull(context, "context");
        List<TianquanMenuItem> menus = filterMenus(catalogMenus, context.permissions());
        List<String> sortedPermCodes = context.permissions().stream().sorted().toList();
        Map<String, Object> scopes = compileDecisions(context.dataScopes());
        return new TianquanMePermissionsResponse(
                context.tenantId(),
                context.subject(),
                context.userId(),
                context.appCode(),
                context.authVersion(),
                context.policyVersion(),
                menus,
                sortedPermCodes,
                scopes
        );
    }
}

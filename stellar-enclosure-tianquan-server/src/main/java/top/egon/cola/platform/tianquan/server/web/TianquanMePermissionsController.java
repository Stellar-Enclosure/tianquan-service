package top.egon.cola.platform.tianquan.server.web;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import top.egon.cola.platform.tianquan.contract.TianquanMePermissionsResponse;
import top.egon.cola.platform.tianquan.contract.TianquanMenuItem;
import top.egon.cola.platform.tianquan.core.TianquanPrincipalContext;
import top.egon.cola.platform.tianquan.core.TianquanScopeCompiler;
import top.egon.cola.platform.tianquan.jianshen.starter.security.CurrentRbac3User;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3UserDetails;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Unified one-shot endpoint returning the caller's effective menus, permissions, and data scopes.
 */
@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanMePermissionsController {

    private static final String DEFAULT_APP_CODE = "tianquan";
    private static final String DEFAULT_TENANT_ID = "default";

    private final TianquanScopeCompiler scopeCompiler;
    private final TianquanMenuCatalogProvider menuCatalogProvider;
    private final CurrentRbac3User currentRbac3User;

    public TianquanMePermissionsController(
            ObjectProvider<TianquanScopeCompiler> scopeCompilerProvider,
            ObjectProvider<TianquanMenuCatalogProvider> menuCatalogProvider,
            ObjectProvider<CurrentRbac3User> currentRbac3UserProvider
    ) {
        this.scopeCompiler = scopeCompilerProvider.getIfAvailable(TianquanScopeCompiler::new);
        this.menuCatalogProvider = menuCatalogProvider.getIfAvailable(TianquanMenuCatalogProvider::defaultCatalog);
        this.currentRbac3User = currentRbac3UserProvider.getIfAvailable(CurrentRbac3User::new);
    }

    @GetMapping("/me/permissions")
    public ResponseEntity<TianquanMePermissionsResponse> mePermissions(
            @RequestParam(name = "appCode", required = false) String appCode,
            Authentication authentication
    ) {
        if (authentication == null || !authentication.isAuthenticated()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication is required");
        }

        Rbac3UserDetails rbac3Details = resolveRbac3UserDetails(authentication);
        if (rbac3Details != null) {
            String effectiveAppCode = firstNonBlank(appCode, rbac3Details.snapshot().systemCode(), DEFAULT_APP_CODE);
            List<TianquanMenuItem> catalogMenus = menuCatalogProvider.menusForApp(effectiveAppCode);
            TianquanPrincipalContext context = new TianquanPrincipalContext(
                    rbac3Details.tenantId(),
                    rbac3Details.identitySub(),
                    rbac3Details.rbac3UserId(),
                    effectiveAppCode,
                    rbac3Details.authVersion(),
                    rbac3Details.policyVersion(),
                    rbac3Details.permissions(),
                    rbac3Details.dataScopes()
            );
            TianquanMePermissionsResponse body = scopeCompiler.compileMePermissions(context, catalogMenus);
            return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
        }

        String effectiveAppCode = firstNonBlank(appCode, DEFAULT_APP_CODE);
        Set<String> permCodes = extractPermissionCodes(authentication);
        List<TianquanMenuItem> catalogMenus = menuCatalogProvider.menusForApp(effectiveAppCode);

        String tenantId = DEFAULT_TENANT_ID;
        String subject = authentication.getName();
        String userId = subject;
        long authVersion = 0L;
        long policyVersion = 0L;

        Object principal = authentication.getPrincipal();
        if (principal instanceof IdentityPrincipal identity) {
            tenantId = identity.tenantId();
            subject = identity.subject();
            userId = identity.subject();
        } else if (principal instanceof Jwt jwt) {
            tenantId = firstNonBlank(jwt.getClaimAsString("tenant_id"), DEFAULT_TENANT_ID);
            subject = firstNonBlank(jwt.getSubject(), authentication.getName());
            userId = firstNonBlank(jwt.getClaimAsString("uid"), subject);
            authVersion = longClaim(jwt, "auth_ver");
            policyVersion = longClaim(jwt, "policy_ver");
        }

        TianquanPrincipalContext context = new TianquanPrincipalContext(
                tenantId,
                subject,
                userId,
                effectiveAppCode,
                authVersion,
                policyVersion,
                permCodes,
                Map.of()
        );
        TianquanMePermissionsResponse body = scopeCompiler.compileMePermissions(context, catalogMenus);
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(body);
    }

    private Rbac3UserDetails resolveRbac3UserDetails(Authentication authentication) {
        if (authentication.getPrincipal() instanceof Rbac3UserDetails details) {
            return details;
        }
        return currentRbac3User.current().orElse(null);
    }

    private static Set<String> extractPermissionCodes(Authentication authentication) {
        Set<String> codes = new LinkedHashSet<>();
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            String raw = authority.getAuthority();
            if (raw == null || raw.isBlank()) {
                continue;
            }
            if (raw.startsWith("TIANQUAN_JIANSHEN_")) {
                codes.add(raw.substring("TIANQUAN_JIANSHEN_".length()));
            } else if (raw.startsWith("CAP_")) {
                codes.add(raw.substring("CAP_".length()));
            } else if (raw.startsWith("SCOPE_")) {
                codes.add(raw.substring("SCOPE_".length()));
            } else {
                codes.add(raw);
            }
        }
        return Set.copyOf(codes);
    }

    private static long longClaim(Jwt jwt, String claim) {
        Object value = jwt.getClaims().get(claim);
        if (value instanceof Number number) {
            return Math.max(0L, number.longValue());
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Math.max(0L, Long.parseLong(text.trim()));
            } catch (NumberFormatException ignored) {
                return 0L;
            }
        }
        return 0L;
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate.trim();
            }
        }
        return null;
    }
}

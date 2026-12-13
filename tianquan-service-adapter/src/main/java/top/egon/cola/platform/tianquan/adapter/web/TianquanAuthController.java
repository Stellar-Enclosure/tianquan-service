package top.egon.cola.platform.tianquan.adapter.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.AuthApplicationService;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@RestController
public class TianquanAuthController {

    private static final List<String> PORTAL_APPS = List.of("tianquan", "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan");

    private final AuthApplicationService authService;
    private final OAuthSecurityApplicationService securityService;
    private final ActorContextResolver actorResolver;

    public TianquanAuthController(AuthApplicationService authService,
                                  OAuthSecurityApplicationService securityService,
                                  ActorContextResolver actorResolver) {
        this.authService = authService;
        this.securityService = securityService;
        this.actorResolver = actorResolver;
    }

    @GetMapping("/api/v1/tianquan/auth/resolve-tenant")
    public TianquanApiResponse<Map<String, Object>> resolveTenant(
            @RequestParam(required = false) String host,
            HttpServletRequest request) {
        String targetHost = (host != null && !host.isBlank()) ? host : resolveRequestHost(request);
        return TianquanApiResponse.ok(authService.resolveTenantByHost(targetHost));
    }

    @PostMapping("/api/v1/tianquan/auth/login")
    public TianquanApiResponse<Map<String, Object>> login(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        String tenantCode = str(body.get("tenantCode"));
        String username = str(body.get("username"));
        String password = str(body.get("password"));
        String channel = str(body.get("channel"));
        String platform = str(body.get("platform"));
        if (platform == null || platform.isBlank()) {
            String ua = request.getHeader(HttpHeaders.USER_AGENT);
            platform = ua != null && ua.length() > 64 ? ua.substring(0, 64) : (ua != null ? ua : "Web Browser");
        }
        String ip = request.getHeader("X-Forwarded-For");
        if (ip == null || ip.isBlank()) {
            ip = request.getRemoteAddr();
        } else if (ip.contains(",")) {
            ip = ip.substring(0, ip.indexOf(',')).trim();
        }
        String requestHost = resolveRequestHost(request);
        return TianquanApiResponse.ok(authService.login(tenantCode, requestHost, username, password, channel, platform, ip));
    }

    @PostMapping("/api/v1/tianquan/auth/logout")
    public TianquanApiResponse<Void> logout(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody(required = false) Map<String, Object> body) {
        String token = null;
        if (authorization != null && authorization.startsWith("Bearer ")) {
            token = authorization.substring(7).trim();
        } else if (body != null && body.get("accessToken") != null) {
            token = String.valueOf(body.get("accessToken"));
        }
        authService.logout(token);
        return TianquanApiResponse.ok("已退出当前端会话", null);
    }

    @GetMapping("/api/v1/tianquan/me/permissions")
    public TianquanApiResponse<MePermissionsView> mePermissions() {
        return TianquanApiResponse.ok(authService.loadMePermissions(actorResolver.requireActor()));
    }

    @GetMapping("/api/v1/tianquan/me/data-scope")
    public TianquanApiResponse<MeDataScopeView> meDataScope(
            @RequestParam(required = false) String appCode) {
        return TianquanApiResponse.ok(authService.loadMeDataScope(actorResolver.requireActor(), appCode));
    }

    @GetMapping("/api/v1/tianquan/me/acl-principals")
    public TianquanApiResponse<Map<String, Object>> aclPrincipals() {
        return TianquanApiResponse.ok(authService.loadAclPrincipals(actorResolver.requireActor()));
    }

    @GetMapping("/api/v1/tianquan/dashboard/overview")
    public TianquanApiResponse<Map<String, Object>> dashboardOverview(
            @RequestParam(required = false) String tz) {
        return TianquanApiResponse.ok(authService.loadDashboardOverview(actorResolver.requireActor(), tz));
    }

    @GetMapping(value = "/api/v1/tianquan/portal/config.js", produces = "application/javascript;charset=UTF-8")
    public ResponseEntity<byte[]> portalRuntimeConfig(HttpServletRequest request) {
        String host = resolveRequestHost(request).replaceAll("[^a-z0-9.-]", "");
        String origin = "https://" + (host.isBlank() ? "localhost" : host);
        StringBuilder bindings = new StringBuilder("{");
        StringBuilder manifest = new StringBuilder("{");
        for (int i = 0; i < PORTAL_APPS.size(); i++) {
            String app = PORTAL_APPS.get(i);
            if (i > 0) {
                bindings.append(',');
                manifest.append(',');
            }
            String resource = origin + "/" + app + "/api";
            String url = origin + "/" + app + "/";
            bindings.append('"').append(app).append("\":{\"resource\":\"").append(resource)
                    .append("\",\"url\":\"").append(url)
                    .append("\",\"standaloneUrl\":\"").append(url).append("\"}");
            manifest.append('"').append(app).append("\":{\"key\":\"").append(app)
                    .append("\",\"displayName\":\"").append(app)
                    .append("\",\"version\":\"0.0.1\",\"contractVersion\":\"workbench-1\",\"compatibleHostRange\":\">=0.0.1 <0.1.0\",\"requiredCapabilities\":[],\"resource\":\"")
                    .append(resource).append("\",\"url\":\"").append(url)
                    .append("\",\"standaloneUrl\":\"").append(url).append("\"}");
        }
        bindings.append('}');
        manifest.append('}');
        String js = "window.__STELLAR_CONFIG__ = Object.freeze({\"portalEnvironment\":\"pve-test\",\"childBindings\":"
                + bindings + ",\"portalManifest\":" + manifest + "});\n";
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noCache().mustRevalidate())
                .contentType(MediaType.parseMediaType("application/javascript;charset=UTF-8"))
                .body(js.getBytes(StandardCharsets.UTF_8));
    }

    @GetMapping({"/.well-known/jwks.json", "/api/v1/tianquan/security/jwks"})
    public Map<String, Object> jwks() {
        return securityService.publicJwks();
    }

    @GetMapping("/.well-known/openid-configuration")
    public Map<String, Object> openidConfiguration(HttpServletRequest request) {
        String base = request.getScheme() + "://" + request.getServerName()
                + ((request.getServerPort() == 80 || request.getServerPort() == 443) ? "" : ":" + request.getServerPort());
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", base);
        doc.put("jwks_uri", base + "/.well-known/jwks.json");
        doc.put("token_endpoint", base + "/api/v1/tianquan/auth/login");
        doc.put("userinfo_endpoint", base + "/api/v1/tianquan/me/permissions");
        doc.put("id_token_signing_alg_values_supported", List.of("RS256"));
        doc.put("response_types_supported", List.of("code"));
        doc.put("grant_types_supported", List.of("authorization_code", "refresh_token", "client_credentials"));
        return doc;
    }

    private String resolveRequestHost(HttpServletRequest request) {
        String fwd = request.getHeader("X-Forwarded-Host");
        if (fwd != null && !fwd.isBlank()) {
            String first = fwd.contains(",") ? fwd.substring(0, fwd.indexOf(',')) : fwd;
            return stripPort(first);
        }
        String hostHeader = request.getHeader(HttpHeaders.HOST);
        if (hostHeader != null && !hostHeader.isBlank()) {
            return stripPort(hostHeader);
        }
        return stripPort(request.getServerName());
    }

    private String stripPort(String host) {
        if (host == null) return "";
        String trimmed = host.trim().toLowerCase(Locale.ROOT);
        int colon = trimmed.indexOf(':');
        return colon > 0 ? trimmed.substring(0, colon) : trimmed;
    }

    private String str(Object o) {
        return o == null ? null : String.valueOf(o).trim();
    }
}

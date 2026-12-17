package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.AuthApplicationService;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthProperties;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

@RestController
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanAuthController {

    public static final String REFRESH_COOKIE_NAME = "tq_rt";
    public static final String CSRF_HEADER = "X-Tianquan-Requested-By";

    private static final List<String> PORTAL_APPS = List.of(
            "tianquan", "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan", "chuanshe", "zongren", "bodu", "liesi");

    private final AuthApplicationService authService;
    private final OAuthSecurityApplicationService securityService;
    private final ActorContextResolver actorResolver;
    private final TianquanAuthProperties authProperties;

    public TianquanAuthController(AuthApplicationService authService,
                                  OAuthSecurityApplicationService securityService,
                                  ActorContextResolver actorResolver,
                                  TianquanAuthProperties authProperties) {
        this.authService = authService;
        this.securityService = securityService;
        this.actorResolver = actorResolver;
        this.authProperties = authProperties;
    }

    @Operation(operationId = "tianquan.auth.resolveTenant", summary = "Resolve tenant metadata by request host")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/auth/resolve-tenant")
    public TianquanApiResponse<Map<String, Object>> resolveTenant(
            @RequestParam(required = false) String host,
            HttpServletRequest request) {
        String targetHost = (host != null && !host.isBlank()) ? host : resolveRequestHost(request);
        return TianquanApiResponse.ok(authService.resolveTenantByHost(targetHost));
    }

    @Operation(operationId = "tianquan.auth.login", summary = "Authenticate user and issue Tianquan session token")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/api/v1/tianquan/auth/login")
    public ResponseEntity<TianquanApiResponse<Map<String, Object>>> login(
            @RequestBody Map<String, Object> body,
            HttpServletRequest request) {
        String tenantCode = str(body.get("tenantCode"));
        String username = str(body.get("username"));
        String password = str(body.get("password"));
        String channel = str(body.get("channel"));
        String platform = resolvePlatform(body, request);
        String ip = resolveClientIp(request);
        String requestHost = resolveRequestHost(request);

        Map<String, Object> data = new LinkedHashMap<>(
                authService.login(tenantCode, requestHost, username, password, channel, platform, ip)
        );
        String refreshToken = str(data.get("refreshToken"));
        long refreshExpiresIn = data.get("refreshExpiresIn") instanceof Number n ? n.longValue() : 604800L;
        boolean keepRefreshInBody = Boolean.TRUE.equals(body.get("returnRefreshToken"))
                || !"web".equalsIgnoreCase(str(data.get("channel")));
        if (!keepRefreshInBody) {
            data.remove("refreshToken");
        }

        ResponseEntity.BodyBuilder builder = ResponseEntity.ok()
                .cacheControl(CacheControl.noStore());
        if (refreshToken != null && !refreshToken.isBlank()) {
            builder.header(HttpHeaders.SET_COOKIE,
                    buildRefreshCookie(refreshToken, refreshExpiresIn, request, requestHost).toString());
        }
        return builder.body(TianquanApiResponse.ok(data));
    }

    @Operation(operationId = "tianquan.auth.refresh", summary = "Refresh Tianquan access token")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/api/v1/tianquan/auth/refresh")
    public ResponseEntity<TianquanApiResponse<Map<String, Object>>> refresh(
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String requestHost = resolveRequestHost(request);
        String cookieRt = extractRefreshCookie(request);
        String bodyRt = body != null ? str(body.get("refreshToken")) : null;

        if ((bodyRt == null || bodyRt.isBlank()) && cookieRt != null && !cookieRt.isBlank()) {
            String csrf = request.getHeader(CSRF_HEADER);
            if (csrf == null || csrf.isBlank()) {
                throw TianquanBizException.forbidden("缺少跨站请求防护头 " + CSRF_HEADER);
            }
        }

        String effectiveRt = (bodyRt != null && !bodyRt.isBlank()) ? bodyRt : cookieRt;
        String platform = resolvePlatform(body, request);
        String ip = resolveClientIp(request);

        final Map<String, Object> data;
        try {
            data = new LinkedHashMap<>(authService.refresh(effectiveRt, requestHost, platform, ip));
        } catch (TianquanBizException ex) {
            ResponseEntity.BodyBuilder errBuilder = ResponseEntity.status(ex.getStatus())
                    .cacheControl(CacheControl.noStore());
            if (ex.getStatus() == 401 || ex.getStatus() == 403) {
                errBuilder.header(HttpHeaders.SET_COOKIE, clearRefreshCookie(request, requestHost).toString());
            }
            return errBuilder.body(TianquanApiResponse.fail(ex.getStatus(), ex.getMessage()));
        }

        String rotatedRt = str(data.get("refreshToken"));
        long refreshExpiresIn = data.get("refreshExpiresIn") instanceof Number n ? n.longValue() : 604800L;
        boolean keepRefreshInBody = (body != null && Boolean.TRUE.equals(body.get("returnRefreshToken")))
                || (bodyRt != null && !bodyRt.isBlank())
                || !"web".equalsIgnoreCase(str(data.get("channel")));
        if (!keepRefreshInBody) {
            data.remove("refreshToken");
        }

        ResponseEntity.BodyBuilder builder = ResponseEntity.ok()
                .cacheControl(CacheControl.noStore());
        if (rotatedRt != null && !rotatedRt.isBlank()) {
            builder.header(HttpHeaders.SET_COOKIE,
                    buildRefreshCookie(rotatedRt, refreshExpiresIn, request, requestHost).toString());
        }
        return builder.body(TianquanApiResponse.ok(data));
    }

    @Operation(operationId = "tianquan.auth.logout", summary = "Logout current terminal session")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/api/v1/tianquan/auth/logout")
    public ResponseEntity<TianquanApiResponse<Void>> logout(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request) {
        String requestHost = resolveRequestHost(request);
        String accessToken = null;
        if (authorization != null && authorization.startsWith("Bearer ")) {
            accessToken = authorization.substring(7).trim();
        } else if (body != null && body.get("accessToken") != null) {
            accessToken = str(body.get("accessToken"));
        }

        String bodyRt = body != null ? str(body.get("refreshToken")) : null;
        String cookieRt = extractRefreshCookie(request);
        if ((accessToken == null || accessToken.isBlank())
                && (bodyRt == null || bodyRt.isBlank())
                && cookieRt != null && !cookieRt.isBlank()) {
            String csrf = request.getHeader(CSRF_HEADER);
            if (csrf == null || csrf.isBlank()) {
                throw TianquanBizException.forbidden("缺少跨站请求防护头 " + CSRF_HEADER);
            }
        }

        String effectiveRt = (bodyRt != null && !bodyRt.isBlank()) ? bodyRt : cookieRt;
        authService.logoutTokens(accessToken, effectiveRt);

        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.SET_COOKIE, clearRefreshCookie(request, requestHost).toString())
                .body(TianquanApiResponse.ok("已退出当前端会话", null));
    }

    @Operation(operationId = "tianquan.auth.mePermissions", summary = "Get current actor RBAC3 effective permissions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/me/permissions")
    public TianquanApiResponse<MePermissionsView> mePermissions() {
        return TianquanApiResponse.ok(authService.loadMePermissions(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.auth.meDataScope", summary = "Get current actor RBAC3 data scope")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/me/data-scope")
    public TianquanApiResponse<MeDataScopeView> meDataScope(
            @RequestParam(required = false) String appCode) {
        return TianquanApiResponse.ok(authService.loadMeDataScope(actorResolver.requireActor(), appCode));
    }

    @Operation(operationId = "tianquan.auth.aclPrincipals", summary = "List ACL candidate principals")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/me/acl-principals")
    public TianquanApiResponse<Map<String, Object>> aclPrincipals(
            @RequestParam(required = false) Long tenantId) {
        return TianquanApiResponse.ok(authService.loadAclPrincipals(actorResolver.requireActor(), tenantId));
    }

    @Operation(operationId = "tianquan.auth.dashboardOverview", summary = "Get Tianquan dashboard overview")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/dashboard/overview")
    public TianquanApiResponse<Map<String, Object>> dashboardOverview(
            @RequestParam(required = false) String tz) {
        return TianquanApiResponse.ok(authService.loadDashboardOverview(actorResolver.requireActor(), tz));
    }

    @Operation(operationId = "tianquan.auth.portalRuntimeConfig", summary = "Get portal micro-frontend runtime config.js")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.auth.wellKnownJwks", summary = "Get public JWKS at well-known path")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/.well-known/jwks.json")
    public Map<String, Object> jwks() {
        return securityService.publicJwks();
    }

    @Operation(operationId = "tianquan.auth.securityJwks", summary = "Get public JWKS at Tianquan API path")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/security/jwks")
    public Map<String, Object> securityJwks() {
        return jwks();
    }

    @Operation(operationId = "tianquan.auth.openidConfiguration", summary = "Get OpenID Connect discovery metadata")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/.well-known/openid-configuration")
    public Map<String, Object> openidConfiguration(HttpServletRequest request) {
        return buildDiscoveryDocument(request);
    }

    @Operation(operationId = "tianquan.auth.oauthAuthorizationServerMetadata", summary = "Get OAuth 2.0 Authorization Server metadata")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/.well-known/oauth-authorization-server")
    public Map<String, Object> oauthAuthorizationServerMetadata(HttpServletRequest request) {
        return buildDiscoveryDocument(request);
    }

    private Map<String, Object> buildDiscoveryDocument(HttpServletRequest request) {
        String host = resolveRequestHost(request);
        String basePrefix;
        if (!host.isBlank() && !isLocalHost(host) && !host.endsWith(".svc.cluster.local")) {
            basePrefix = "https://" + host + "/tianquan";
        } else {
            basePrefix = request.getScheme() + "://" + request.getServerName()
                    + ((request.getServerPort() == 80 || request.getServerPort() == 443) ? "" : ":" + request.getServerPort());
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("issuer", authProperties.getIssuer());
        doc.put("jwks_uri", basePrefix + "/oauth2/jwks");
        doc.put("token_endpoint", basePrefix + "/oauth2/token");
        doc.put("userinfo_endpoint", basePrefix + "/api/v1/tianquan/me/permissions");
        doc.put("id_token_signing_alg_values_supported", List.of("RS256"));
        doc.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post"));
        doc.put("grant_types_supported", List.of("client_credentials", "refresh_token"));
        return doc;
    }

    private ResponseCookie buildRefreshCookie(String value, long maxAgeSec, HttpServletRequest req, String requestHost) {
        return ResponseCookie.from(REFRESH_COOKIE_NAME, value)
                .httpOnly(true)
                .secure(isSecureRequest(req, requestHost))
                .sameSite("Strict")
                .path(resolveCookiePath(requestHost))
                .maxAge(Duration.ofSeconds(Math.max(0L, maxAgeSec)))
                .build();
    }

    private ResponseCookie clearRefreshCookie(HttpServletRequest req, String requestHost) {
        return buildRefreshCookie("", 0L, req, requestHost);
    }

    private static String extractRefreshCookie(HttpServletRequest request) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie c : cookies) {
            if (REFRESH_COOKIE_NAME.equals(c.getName()) && c.getValue() != null && !c.getValue().isBlank()) {
                return c.getValue().trim();
            }
        }
        return null;
    }

    private static boolean isSecureRequest(HttpServletRequest request, String requestHost) {
        if (request.isSecure()) {
            return true;
        }
        String proto = request.getHeader("X-Forwarded-Proto");
        if (proto != null && proto.toLowerCase(Locale.ROOT).startsWith("https")) {
            return true;
        }
        return !isLocalHost(requestHost);
    }

    private static String resolveCookiePath(String requestHost) {
        return isLocalHost(requestHost) ? "/" : "/tianquan/api/v1/tianquan/auth";
    }

    private static boolean isLocalHost(String host) {
        return host == null || host.isBlank()
                || "localhost".equalsIgnoreCase(host)
                || "127.0.0.1".equals(host)
                || "::1".equals(host);
    }

    private static String resolvePlatform(Map<String, Object> body, HttpServletRequest request) {
        String platform = body != null && body.get("platform") != null ? String.valueOf(body.get("platform")).trim() : null;
        if (platform == null || platform.isBlank()) {
            String ua = request.getHeader(HttpHeaders.USER_AGENT);
            platform = ua != null && ua.length() > 64 ? ua.substring(0, 64) : (ua != null ? ua : "Web Browser");
        }
        return platform;
    }

    private static String resolveClientIp(HttpServletRequest request) {
        String ip = request.getHeader("X-Forwarded-For");
        if (ip == null || ip.isBlank()) {
            return request.getRemoteAddr();
        }
        return ip.contains(",") ? ip.substring(0, ip.indexOf(',')).trim() : ip.trim();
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

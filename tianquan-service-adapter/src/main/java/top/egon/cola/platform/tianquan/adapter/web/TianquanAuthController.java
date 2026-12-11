package top.egon.cola.platform.tianquan.adapter.web;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.AuthApplicationService;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@RestController
public class TianquanAuthController {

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
        return TianquanApiResponse.ok(authService.login(tenantCode, username, password, channel, platform, ip));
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

    private String str(Object o) {
        return o == null ? null : String.valueOf(o).trim();
    }
}

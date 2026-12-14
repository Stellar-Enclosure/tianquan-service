package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanOAuth2Exception;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Standard RFC 6749 / RFC 7517 OAuth2 endpoints for service-to-service {@code client_credentials}
 * JWT issuance and public JWKS exposure.
 */
@RestController
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanOAuth2Controller {

    private final OAuthSecurityApplicationService securityService;

    public TianquanOAuth2Controller(OAuthSecurityApplicationService securityService) {
        this.securityService = securityService;
    }

    @Operation(operationId = "tianquan.oauth2.jwks", summary = "Get OAuth2 public JWKS")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/oauth2/jwks")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(Duration.ofMinutes(5)).cachePublic())
                .body(securityService.publicJwks());
    }

    @Operation(operationId = "tianquan.oauth2.apiJwks", summary = "Get OAuth2 public JWKS at API v1 path")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/api/v1/tianquan/oauth2/jwks")
    public ResponseEntity<Map<String, Object>> apiJwks() {
        return jwks();
    }

    @Operation(operationId = "tianquan.oauth2.issueToken", summary = "Issue OAuth2 client_credentials JWT")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping(
            value = "/oauth2/token",
            consumes = {MediaType.APPLICATION_FORM_URLENCODED_VALUE, MediaType.ALL_VALUE}
    )
    public ResponseEntity<Map<String, Object>> issueTokenForm(
            @RequestParam Map<String, String> params,
            HttpServletRequest request
    ) {
        return handleTokenRequest(
                params.get("grant_type"),
                params.get("client_id"),
                params.get("client_secret"),
                params.get("scope"),
                firstNonBlank(params.get("audience"), params.get("resource")),
                request
        );
    }

    @Operation(operationId = "tianquan.oauth2.apiIssueToken", summary = "Issue OAuth2 client_credentials JWT at API v1 path")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping(
            value = "/api/v1/tianquan/oauth2/token",
            consumes = {MediaType.APPLICATION_FORM_URLENCODED_VALUE, MediaType.ALL_VALUE}
    )
    public ResponseEntity<Map<String, Object>> apiIssueTokenForm(
            @RequestParam Map<String, String> params,
            HttpServletRequest request
    ) {
        return issueTokenForm(params, request);
    }

    @Operation(hidden = true)
    @PostMapping(
            value = {"/oauth2/token", "/api/v1/tianquan/oauth2/token"},
            consumes = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<Map<String, Object>> issueTokenJson(
            @RequestBody(required = false) Map<String, Object> body,
            HttpServletRequest request
    ) {
        Map<String, Object> safe = body != null ? body : Map.of();
        return handleTokenRequest(
                str(safe.get("grant_type")),
                str(safe.get("client_id")),
                str(safe.get("client_secret")),
                str(safe.get("scope")),
                firstNonBlank(str(safe.get("audience")), str(safe.get("resource"))),
                request
        );
    }

    private ResponseEntity<Map<String, Object>> handleTokenRequest(
            String grantType,
            String bodyClientId,
            String bodyClientSecret,
            String scope,
            String audience,
            HttpServletRequest request
    ) {
        try {
            String clientId = bodyClientId;
            String clientSecret = bodyClientSecret;

            String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
            if (authHeader != null && authHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
                String[] pair = decodeBasicAuth(authHeader.substring(6).trim());
                if (bodyClientId != null && !bodyClientId.isBlank() && !bodyClientId.trim().equals(pair[0])) {
                    throw new TianquanOAuth2Exception(400, "invalid_request", "Conflicting client_id in Basic header and request body");
                }
                clientId = pair[0];
                clientSecret = pair[1];
            }

            Map<String, Object> issued = securityService.issueOAuth2Token(grantType, clientId, clientSecret, scope, audience);
            return ResponseEntity.ok()
                    .cacheControl(CacheControl.noStore())
                    .header(HttpHeaders.PRAGMA, "no-cache")
                    .body(issued);
        } catch (TianquanOAuth2Exception ex) {
            return oauthErrorResponse(ex);
        }
    }

    private static ResponseEntity<Map<String, Object>> oauthErrorResponse(TianquanOAuth2Exception ex) {
        Map<String, Object> err = new LinkedHashMap<>();
        err.put("error", ex.getOauthError());
        err.put("error_description", ex.getMessage());
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(ex.getHttpStatus())
                .cacheControl(CacheControl.noStore())
                .header(HttpHeaders.PRAGMA, "no-cache");
        if (ex.getHttpStatus() == 401) {
            builder.header(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"tianquan-oauth2\"");
        }
        return builder.body(err);
    }

    private static String[] decodeBasicAuth(String encoded) {
        final String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new TianquanOAuth2Exception(401, "invalid_client", "Malformed Basic Authorization header");
        }
        int colon = decoded.indexOf(':');
        if (colon <= 0) {
            throw new TianquanOAuth2Exception(401, "invalid_client", "Invalid Basic Authorization credentials");
        }
        String rawId = decoded.substring(0, colon);
        String rawSecret = decoded.substring(colon + 1);
        return new String[]{
                URLDecoder.decode(rawId, StandardCharsets.UTF_8),
                URLDecoder.decode(rawSecret, StandardCharsets.UTF_8)
        };
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) {
            return a.trim();
        }
        return (b != null && !b.isBlank()) ? b.trim() : null;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o).trim();
    }
}

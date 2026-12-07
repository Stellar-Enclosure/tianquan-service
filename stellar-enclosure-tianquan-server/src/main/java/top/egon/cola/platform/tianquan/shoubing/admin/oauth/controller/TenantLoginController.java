package top.egon.cola.platform.tianquan.shoubing.admin.oauth.controller;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.RealmTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.TenantIssuerService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthBrowserInteractionComponent;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.support.OAuthTenantProtocol;

@RestController("tenantLoginController")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Slf4j
public class TenantLoginController {

    @NonNull
    @Qualifier("tenantIssuerService")
    private final TenantIssuerService tenantIssuerService;
    @NonNull
    @Qualifier("oauthAuthorizationRequestCache")
    private final RequestCache requestCache;

    @GetMapping(value = "/tenants/{tenantId:[1-9][0-9]{0,18}}/login", produces = MediaType.TEXT_HTML_VALUE)
    @Operation(operationId = "oauthSasLoginPage", summary = "Render the exact tenant issuer login form")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Login form",
                    content = @Content(mediaType = "text/html", schema = @Schema(type = "string"))),
            @ApiResponse(responseCode = "404", description = "No current authorization transaction"),
            @ApiResponse(responseCode = "503", description = "Issuer registry unavailable")
    })
    public ResponseEntity<String> loginPage(
            @Parameter(description = "Positive business tenant identifier") @PathVariable String tenantId,
            HttpServletRequest request) {
        TrustedRealmBO trustedRealm = tenantIssuerService.resolveCurrentIssuer();
        if (trustedRealm.getRealmType() != RealmTypeEnum.TENANT
                || trustedRealm.isHumanIssuer() || !tenantId.equals(Long.toString(trustedRealm.getBusinessTenantId()))) {
            return ResponseEntity.notFound().cacheControl(CacheControl.noStore()).build();
        }
        return loginForm(request, trustedRealm);
    }

    @GetMapping(value = "/login", produces = MediaType.TEXT_HTML_VALUE)
    @Operation(operationId = "oauthSasOriginLoginPage", summary = "Render the origin issuer login form")
    public ResponseEntity<String> loginAtOrigin(HttpServletRequest request) {
        TrustedRealmBO realm = OAuthTenantProtocol.boundRealm(request);
        if (realm == null || !realm.isHumanIssuer()) {
            return ResponseEntity.notFound().cacheControl(CacheControl.noStore()).build();
        }
        return loginForm(request, realm);
    }

    private ResponseEntity<String> loginForm(HttpServletRequest request, TrustedRealmBO trustedRealm) {
        SavedRequest saved = requestCache.getRequest(request, null);
        if (!isAuthorizeRequest(saved, trustedRealm)) {
            return ResponseEntity.notFound().cacheControl(CacheControl.noStore()).build();
        }
        Object csrfValue = request.getAttribute(CsrfToken.class.getName());
        if (!(csrfValue instanceof CsrfToken csrfToken)) {
            return ResponseEntity.badRequest().cacheControl(CacheControl.noStore()).build();
        }
        String action = trustedRealm.getIssuer().getRawPath() + "/login";
        String token = csrfToken.getToken();
        boolean loginError = request.getParameter("error") != null;
        String logoutNotice = OAuthBrowserInteractionComponent.name("logged-out", trustedRealm);
        boolean loggedOut = "1".equals(OAuthBrowserInteractionComponent.cookie(request, logoutNotice));
        var loginContext = JsonNodeFactory.instance.objectNode()
                .put("action", action)
                .put("csrfToken", token)
                .put("tenantId", trustedRealm.getBusinessTenantId().toString())
                .put("error", loginError ? "invalid_credentials" : null);
        if (loggedOut) { loginContext.put("loggedOut", true); }
        String context = loginContext.toString()
                // JSON is embedded in a script raw-text element, where HTML entities do not apply.
                .replace("<", "\\u003c")
                .replace(">", "\\u003e")
                .replace("&", "\\u0026");
        String html = """
                <!doctype html>
                <html lang="en">
                <head>
                  <meta charset="utf-8">
                  <meta name="viewport" content="width=device-width, initial-scale=1">
                  <meta name="referrer" content="no-referrer">
                  <title>Sign in · Stellar Enclosure</title>
                  <link rel="stylesheet" href="/auth-assets/stellar-login.css">
                </head>
                <body class="stellar-login-document">
                  <div id="stellar-login-root"></div>
                  <main id="stellar-login-fallback">
                    <h1>Sign in</h1>
                    %s
                    <form method="post" action="%s">
                      <label>Username<input name="username" autocomplete="username" required maxlength="128"></label>
                      <label>Password<input type="password" name="password" autocomplete="current-password" required maxlength="1024"></label>
                      <input type="hidden" name="_csrf" value="%s">
                      <button type="submit">Sign in</button>
                    </form>
                  </main>
                  <script id="stellar-login-context" type="application/json">%s</script>
                  <script type="module" src="/auth-assets/stellar-login.js"></script>
                </body>
                </html>
                """.formatted(
                loginError ? "<p role=\"alert\">Sign in failed. Check your credentials and try again.</p>" : "",
                escapeHtml(action), escapeHtml(token), context);
        var response = ResponseEntity.ok()
                .contentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8))
                .cacheControl(CacheControl.noStore())
                .header("Referrer-Policy", "no-referrer")
                .header("X-Content-Type-Options", "nosniff");
        if (loggedOut) {
            response.header(HttpHeaders.SET_COOKIE, OAuthBrowserInteractionComponent.responseCookie(logoutNotice, "", Duration.ZERO));
        }
        return response.body(html);
    }

    private static boolean isAuthorizeRequest(SavedRequest saved, TrustedRealmBO trustedRealm) {
        if (!(saved instanceof DefaultSavedRequest defaultSaved)
                || !"GET".equals(defaultSaved.getMethod())) {
            return false;
        }
        try {
            URI uri = URI.create(defaultSaved.getRedirectUrl());
            return uri.isAbsolute() && uri.getUserInfo() == null && uri.getFragment() == null
                    && (!trustedRealm.isHumanIssuer() || "https".equals(uri.getScheme())
                            && Objects.equals(uri.getRawAuthority(), trustedRealm.getIssuer().getRawAuthority()))
                    && Objects.equals(uri.getRawPath(), trustedRealm.getIssuer().getRawPath() + "/oauth2/authorize");
        } catch (IllegalArgumentException failure) {
            return false;
        }
    }

    private static String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("\"", "&quot;")
                .replace("<", "&lt;").replace(">", "&gt;");
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.oauth.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.redisson.client.RedisException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.component.common.crypto.digest.Digests;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.RealmTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.TenantIssuerService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.support.OAuthTenantProtocol;

@RestController("oauthConsentController")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Slf4j
@Validated
public class OAuthConsentController {

    private static final String CONSENT_STYLE = """
            :root {
              color-scheme: dark;
              font: 16px/1.5 system-ui, sans-serif;
              color: #eaf0ff;
              background: #070b18;
            }
            body {
              margin: 0;
              min-height: 100vh;
              display: grid;
              place-items: center;
              background: radial-gradient(ellipse at 15% 10%, #1a2750 0, transparent 50%),
                radial-gradient(ellipse at 90% 100%, #13283c 0, transparent 55%), #070b18;
            }
            main {
              box-sizing: border-box;
              width: min(32rem, calc(100% - 2rem));
              margin: 1rem;
              padding: clamp(1.25rem, 5vw, 2.5rem);
              border: 1px solid #35466b;
              border-radius: 1.5rem;
              background: #10182ce8;
              box-shadow: 0 1.25rem 4rem #03050f80;
              overflow-wrap: anywhere;
            }
            h1 { margin: 0 0 1rem; font-size: clamp(1.5rem, 5vw, 2rem); line-height: 1.2; }
            p { margin: 0.5rem 0; color: #b8c5e1; }
            fieldset { min-inline-size: 0; margin: 1.25rem 0; padding: 0.75rem; border: 1px solid #35466b; border-radius: 0.75rem; }
            legend { padding-inline: 0.5rem; }
            label { display: flex; align-items: center; gap: 0.5rem; padding: 0.375rem 0; cursor: pointer; }
            input { accent-color: #84afff; }
            button {
              width: 100%;
              min-height: 2.75rem;
              padding: 0.5rem 0.75rem;
              border: 1px solid transparent;
              border-radius: 0.625rem;
              background: linear-gradient(110deg, #9db8ff, #7ee4ef);
              color: #091427;
              font: inherit;
              font-weight: 650;
              cursor: pointer;
            }
            form + form button { margin-top: 0.75rem; border-color: #35466b; background: transparent; color: #eaf0ff; }
            button:hover { filter: brightness(1.12); }
            :focus-visible { outline: 2px solid #9ddfff; outline-offset: 3px; }
            """;
    private static final String CONSENT_STYLE_HASH = Base64.getEncoder()
            .encodeToString(HexFormat.of().parseHex(Digests.sha256Hex(CONSENT_STYLE)));

    @NonNull
    @Qualifier("tenantIssuerService")
    private final TenantIssuerService issuers;
    @NonNull
    @Qualifier("tenantAuthorizationService")
    private final OAuth2AuthorizationService authorizations;
    @NonNull
    @Qualifier("tenantRegisteredClientRepository")
    private final RegisteredClientRepository clients;

    @GetMapping(value = "/tenants/{tenantId}/consent", produces = MediaType.TEXT_HTML_VALUE)
    @Operation(operationId = "oauthSasConsentPage", summary = "Render the current native tenant consent transaction")
    @SecurityRequirement(name = "oauthAuthenticationCookie")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Escaped consent form with interaction-bound CSRF",
                    content = @Content(mediaType = "text/html", schema = @Schema(type = "string"))),
            @ApiResponse(responseCode = "400", description = "Invalid bounded query"),
            @ApiResponse(responseCode = "401", description = "Authentication JWT required"),
            @ApiResponse(responseCode = "404", description = "No matching current consent transaction"),
            @ApiResponse(responseCode = "503", description = "Authorization store unavailable")
    })
    public ResponseEntity<String> consentPage(
            @Parameter(description = "Canonical positive business tenant identifier")
            @Pattern(regexp = "[1-9][0-9]{0,18}") @PathVariable String tenantId,
            @NotBlank @Size(max = 128) @RequestParam("client_id") String clientId,
            @NotBlank @Size(max = 256) @Pattern(regexp = "[A-Za-z0-9_-]{32,256}={0,2}") @RequestParam String state,
            @Size(max = 8320) @RequestParam(required = false) String scope,
            HttpServletRequest request) {
        return consentForm(tenantId, clientId, state, scope, request, false);
    }

    @GetMapping(value = "/consent", produces = MediaType.TEXT_HTML_VALUE)
    @Operation(operationId = "oauthSasOriginConsentPage", summary = "Render the origin issuer consent transaction")
    @SecurityRequirement(name = "oauthAuthenticationCookie")
    public ResponseEntity<String> consentAtOrigin(
            @NotBlank @Size(max = 128) @RequestParam("client_id") String clientId,
            @NotBlank @Size(max = 256) @Pattern(regexp = "[A-Za-z0-9_-]{32,256}={0,2}") @RequestParam String state,
            @Size(max = 8320) @RequestParam(required = false) String scope, HttpServletRequest request) {
        TrustedRealmBO realm = OAuthTenantProtocol.boundRealm(request);
        if (realm == null || !realm.isHumanIssuer()) {
            return failure(404, "No current authorization transaction");
        }
        return consentForm(realm.getBusinessTenantId().toString(), clientId, state, scope, request, true);
    }

    private ResponseEntity<String> consentForm(String tenantId, String clientId, String state, String scope,
            HttpServletRequest request, boolean human) {
        if (!boundedSingleQuery(request)) {
            return failure(400, "Request rejected");
        }
        try {
            TrustedRealmBO realm = issuers.resolveCurrentIssuer();
            if (realm.getRealmType() != RealmTypeEnum.TENANT
                    || realm.isHumanIssuer() != human
                    || !tenantId.equals(Long.toString(realm.getBusinessTenantId()))) {
                return failure(404, "No current authorization transaction");
            }
            OAuth2Authorization authorization = authorizations.findByToken(state, new OAuth2TokenType("state"));
            RegisteredClient client = clients.findByClientId(clientId);
            OAuth2AuthorizationRequest authorizationRequest = authorization == null ? null
                    : authorization.getAttribute(OAuth2AuthorizationRequest.class.getName());
            if (authorizationRequest == null || client == null
                    || !client.getId().equals(authorization.getRegisteredClientId())
                    || !clientId.equals(authorizationRequest.getClientId())
                    || !matchingRequestedScopes(scope, authorizationRequest.getScopes())) {
                return failure(404, "No current authorization transaction");
            }
            Object csrfAttribute = request.getAttribute(CsrfToken.class.getName());
            if (!(csrfAttribute instanceof CsrfToken csrf)) {
                return failure(400, "Request rejected");
            }
            String commonFields = hidden("client_id", clientId) + hidden("state", state)
                    + hidden(csrf.getParameterName(), csrf.getToken());
            String action = escape(realm.getIssuer().getRawPath() + "/oauth2/authorize");
            StringBuilder html = new StringBuilder("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
                    + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                    + "<meta name=\"referrer\" content=\"no-referrer\"><title>Authorize application · Stellar Enclosure</title>"
                    + "<style>" + CONSENT_STYLE + "</style></head><body>"
                    + "<main><h1>Authorize application</h1><p>");
            html.append(escape(client.getClientName())).append("</p><p>Tenant ").append(escape(tenantId))
                    .append("</p><p>Select only the permissions you allow.</p><form method=\"post\" action=\"")
                    .append(action).append("\">").append(commonFields).append("<fieldset><legend>Requested permissions</legend>");
            List<String> scopes = authorizationRequest.getScopes().stream().sorted().toList();
            for (int index = 0; index < scopes.size(); index++) {
                String requested = scopes.get(index);
                if ("openid".equals(requested)) {
                    html.append("<p>OpenID identity is included only when permissions are approved.</p>");
                    continue;
                }
                html.append("<label for=\"scope-").append(index).append("\"><input id=\"scope-")
                        .append(index).append("\" type=\"checkbox\" name=\"scope\" value=\"")
                        .append(escape(requested)).append("\">").append(escape(requested)).append("</label>");
            }
            html.append("</fieldset><button type=\"submit\">Allow selected permissions</button></form>")
                    .append("<form method=\"post\" action=\"").append(action).append("\">").append(commonFields)
                    .append(hidden("consent_action", "deny"))
                    .append("<button type=\"submit\">Cancel authorization</button></form></main></body></html>");
            return response(200, html.toString());
        } catch (OAuth2AuthenticationException rejected) {
            return failure("temporarily_unavailable".equals(rejected.getError().getErrorCode()) ? 503 : 404,
                    "Request could not be completed");
        } catch (DataAccessException | RedisException unavailable) {
            return failure(503, "Request temporarily unavailable");
        }
    }

    @ExceptionHandler({ConstraintViolationException.class, MissingServletRequestParameterException.class})
    public ResponseEntity<String> invalidQuery() {
        return failure(400, "Request rejected");
    }

    private static boolean boundedSingleQuery(HttpServletRequest request) {
        if (request.getQueryString() != null && request.getQueryString().length() > 16 * 1024
                || !Set.of("client_id", "state", "scope").containsAll(request.getParameterMap().keySet())) {
            return false;
        }
        return request.getParameterMap().values().stream().allMatch(values -> values != null && values.length == 1);
    }

    private static boolean matchingRequestedScopes(String supplied, Set<String> requested) {
        if (supplied == null) {
            return true;
        }
        List<String> values = Arrays.asList(supplied.split(" ", -1));
        return values.size() <= 64 && values.stream().noneMatch(String::isBlank)
                && Set.copyOf(values).size() == values.size() && Set.copyOf(values).equals(requested);
    }

    private static String hidden(String name, String value) {
        return "<input type=\"hidden\" name=\"" + escape(name) + "\" value=\"" + escape(value) + "\">";
    }

    private static String escape(String value) {
        return value.replace("&", "&amp;").replace("\"", "&quot;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static ResponseEntity<String> failure(int status, String message) {
        return response(status, "<!doctype html><html><body><main><p>" + message + "</p></main></body></html>");
    }

    private static ResponseEntity<String> response(int status, String html) {
        return ResponseEntity.status(status).contentType(new MediaType("text", "html", StandardCharsets.UTF_8))
                .cacheControl(CacheControl.noStore()).header("Referrer-Policy", "no-referrer")
                .header("X-Content-Type-Options", "nosniff")
                .header("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
                        + (status == 200 ? "; style-src 'sha256-" + CONSENT_STYLE_HASH + "'" : ""))
                .body(html);
    }
}

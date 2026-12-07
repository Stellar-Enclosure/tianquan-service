package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import java.net.URI;
import java.util.List;
import java.util.Objects;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;

/** Server-owned Portal registrations. A standalone callback never inherits an embedded registration. */
@ConfigurationProperties("egon.tianquan-shoubing.oauth")
public record OAuthPortalProperties(List<SessionBinding> portalSessions) {
    public static final String BEAN_NAME = "egon.tianquan-shoubing.oauth-" +
            "top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthPortalProperties";

    public OAuthPortalProperties {
        portalSessions = portalSessions == null ? List.of() : List.copyOf(portalSessions);
        if (portalSessions.stream().map(binding -> List.of(Long.toString(binding.tenantId()),
                OAuthHumanIssuerBindingBO.isHumanOrigin(binding.issuer()) ? binding.issuer().toASCIIString() : ""))
                .distinct().count() != portalSessions.size()) {
            throw new IllegalArgumentException("Only one Portal session registration is permitted per tenant and issuer");
        }
    }

    public record SessionBinding(long tenantId, String clientId, URI resource, URI redirectUri,
            List<EmbeddedClientBinding> embeddedClients, URI issuer) {
        @ConstructorBinding
        public SessionBinding {
            if (tenantId <= 0) { throw new IllegalArgumentException("Portal tenantId must be positive"); }
            validateClient(clientId, resource, redirectUri);
            if (issuer != null && !validExplicitIssuer(issuer, tenantId, redirectUri)) {
                throw new IllegalArgumentException("Invalid origin issuer Portal registration");
            }
            embeddedClients = embeddedClients == null ? List.of() : List.copyOf(embeddedClients);
            String origin = OAuthPortalProperties.origin(redirectUri);
            if (embeddedClients.stream().anyMatch(client -> !origin.equals(OAuthPortalProperties.origin(client.redirectUri())))) {
                throw new IllegalArgumentException("Embedded OAuth callbacks must use the Portal origin");
            }
        }

        public SessionBinding(long tenantId, String clientId, URI resource, URI redirectUri,
                List<EmbeddedClientBinding> embeddedClients) {
            this(tenantId, clientId, resource, redirectUri, embeddedClients, null);
        }

        public String origin() { return OAuthPortalProperties.origin(redirectUri); }

        private boolean contains(String client, String audience, String redirect) {
            return matches(clientId, resource, redirectUri, client, audience, redirect)
                    || embeddedClients.stream().anyMatch(binding -> matches(binding.clientId(), binding.resource(),
                            binding.redirectUri(), client, audience, redirect));
        }
    }

    public record EmbeddedClientBinding(String clientId, URI resource, URI redirectUri) {
        public EmbeddedClientBinding { validateClient(clientId, resource, redirectUri); }
    }

    public SessionBinding session(Long tenantId) {
        return portalSessions.stream().filter(binding -> Objects.equals(tenantId, binding.tenantId()) && binding.issuer() == null)
                .findFirst().orElse(null);
    }

    public SessionBinding session(Long tenantId, URI issuer) {
        var exact = portalSessions.stream().filter(binding -> Objects.equals(tenantId, binding.tenantId())
                && Objects.equals(issuer, binding.issuer())).findFirst();
        if (exact.isPresent() || OAuthHumanIssuerBindingBO.isHumanOrigin(issuer)) { return exact.orElse(null); }
        return session(tenantId);
    }

    public SessionBinding session(TrustedRealmBO realm) {
        var issuerBinding = realm.getHumanIssuerBinding();
        if (!realm.isHumanIssuer() || issuerBinding == null || !issuerBinding.managed()) {
            return session(realm.getBusinessTenantId(), realm.getIssuer());
        }
        var portal = issuerBinding.clients().stream().filter(client -> "portal".equals(client.appCode()))
                .findFirst().orElse(null);
        if (portal == null) return null;
        List<EmbeddedClientBinding> embedded = issuerBinding.clients().stream()
                .flatMap(client -> client.redirectUris().stream().filter(uri -> uri.getRawPath().startsWith("/auth/oidc/child-popup/"))
                        .map(uri -> new EmbeddedClientBinding(client.clientId(), client.resource(), uri)))
                .toList();
        return new SessionBinding(issuerBinding.tenantId(), portal.clientId(), portal.resource(),
                portal.redirectUris().getFirst(), embedded, realm.getIssuer());
    }

    public SessionBinding trustedClient(TrustedRealmBO realm, String clientId, String resource, String redirectUri) {
        SessionBinding session = session(realm);
        return session != null && session.contains(clientId, resource, redirectUri) ? session : null;
    }

    public SessionBinding trustedClient(Long tenantId, String clientId, String resource, String redirectUri) {
        return trustedClient(tenantId, null, clientId, resource, redirectUri);
    }

    public SessionBinding trustedClient(Long tenantId, URI issuer, String clientId, String resource, String redirectUri) {
        SessionBinding session = session(tenantId, issuer);
        return session != null && session.contains(clientId, resource, redirectUri) ? session : null;
    }

    public List<String> origins() {
        return portalSessions.stream().filter(binding -> !OAuthHumanIssuerBindingBO.isHumanOrigin(binding.issuer()))
                .map(SessionBinding::origin).distinct().toList();
    }

    public boolean requiresConsent(Long tenantId, OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        return requiresConsent(tenantId, null, context);
    }

    public boolean requiresConsent(Long tenantId, URI issuer, OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        return requiresConsent(session(tenantId, issuer), context);
    }

    public boolean requiresConsent(TrustedRealmBO realm, OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        return requiresConsent(session(realm), context);
    }

    private static boolean requiresConsent(SessionBinding binding, OAuth2AuthorizationCodeRequestAuthenticationContext context) {
        var client = context.getRegisteredClient();
        var request = context.getAuthorizationRequest();
        if (client.getClientAuthenticationMethods().equals(java.util.Set.of(ClientAuthenticationMethod.NONE))
                && binding != null && binding.contains(client.getClientId(),
                        Objects.toString(request.getAdditionalParameters().get("resource"), null), request.getRedirectUri())) {
            return false;
        }
        var scopes = request.getScopes();
        var consent = context.getAuthorizationConsent();
        return client.getClientSettings().isRequireAuthorizationConsent()
                && !scopes.equals(java.util.Set.of("openid"))
                && (consent == null || !consent.getScopes().containsAll(scopes));
    }

    private static boolean matches(String expectedClient, URI expectedResource, URI expectedRedirect,
            String client, String resource, String redirect) {
        return expectedClient.equals(client) && expectedResource.toASCIIString().equals(resource)
                && expectedRedirect.toASCIIString().equals(redirect);
    }

    private static void validateClient(String clientId, URI resource, URI redirectUri) {
        if (clientId == null || clientId.isBlank() || clientId.length() > 128
                || !validUri(resource) || !validUri(redirectUri)) {
            throw new IllegalArgumentException("Invalid Portal OAuth registration");
        }
    }

    private static boolean validUri(URI uri) {
        return uri != null && uri.getHost() != null && uri.getUserInfo() == null
                && uri.getRawFragment() == null && uri.getRawQuery() == null
                && ("https".equals(uri.getScheme()) || "http".equals(uri.getScheme())
                        && "127.0.0.1".equals(uri.getHost()) && uri.getPort() > 0);
    }

    private static boolean validExplicitIssuer(URI issuer, long tenantId, URI redirect) {
        if (OAuthHumanIssuerBindingBO.isHumanOrigin(issuer)) {
            return issuer.getHost().equals("auth-" + redirect.getRawAuthority())
                    && "/portal/auth/oidc/callback/portal-path-v1".equals(redirect.getRawPath());
        }
        return validUri(issuer) && ("/tenants/" + tenantId).equals(issuer.getRawPath());
    }

    private static String origin(URI uri) {
        return uri.getScheme() + "://" + uri.getRawAuthority();
    }
}

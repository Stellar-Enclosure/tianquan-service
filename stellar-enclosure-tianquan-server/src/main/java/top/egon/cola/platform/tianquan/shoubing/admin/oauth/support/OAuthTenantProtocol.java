package top.egon.cola.platform.tianquan.shoubing.admin.oauth.support;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Optional;
import java.util.regex.Pattern;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthClientBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRouteKindEnum;

/** Shared path and client predicates for the existing servlet protocol chain. */
public final class OAuthTenantProtocol {
    private static final Pattern LEGACY_TENANT = Pattern.compile("/tenants/[1-9][0-9]{0,18}(/.+)");
    private static final String VERIFIED_REALM = OAuthTenantProtocol.class.getName() + ".verifiedRealm";

    private OAuthTenantProtocol() { }

    public static Optional<TenantIngressRequestContextVO> ingress(HttpServletRequest request) {
        return TenantIngressRequestContextVO.find(request)
                .filter(context -> context.routeKind() == TenantIngressRouteKindEnum.OAUTH_PROTOCOL);
    }

    public static String path(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }

    public static boolean endpoint(HttpServletRequest request, String endpoint) {
        var requestPath = path(request);
        if (ingress(request).isPresent()) {
            return endpoint.equals(requestPath);
        }
        var legacy = LEGACY_TENANT.matcher(requestPath);
        return legacy.matches() && endpoint.equals(legacy.group(1));
    }

    public static boolean browserEndpoint(HttpServletRequest request) {
        return endpoint(request, "/login") || endpoint(request, "/oauth2/authorize") || endpoint(request, "/consent")
                || endpoint(request, "/logout") || endpoint(request, "/password-change");
    }

    public static void bindRealm(HttpServletRequest request, TrustedRealmBO realm) {
        request.setAttribute(VERIFIED_REALM, realm);
    }

    public static TrustedRealmBO boundRealm(HttpServletRequest request) {
        return request.getAttribute(VERIFIED_REALM) instanceof TrustedRealmBO realm ? realm : null;
    }

    public static boolean permitsProtocolClient(TrustedRealmBO realm, OAuthClientBO client) {
        var context = AuthorizationServerContextHolder.getContext();
        return realm.permitsProtocolClient(client)
                && (!(context instanceof BoundIssuerContext bound)
                        || permitsIngressClient(bound.ingress(), realm, client, bound.revoking()));
    }

    public static boolean permitsIngressClient(TenantIngressRequestContextVO ingress, TrustedRealmBO realm,
            OAuthClientBO client, boolean revoking) {
        if (realm.getHumanIssuerBinding() == null) { return false; }
        String appCode = realm.getHumanIssuerBinding().clients().stream()
                .filter(candidate -> candidate.clientId().equals(client.getClientId()))
                .map(candidate -> candidate.appCode()).findFirst().orElse(null);
        if (appCode == null) { return false; }
        var app = ingress.snapshot().apps().get(appCode);
        if (app == null && ("yaoguang".equals(appCode) || "tianji".equals(appCode) || "tianxuan".equals(appCode))) {
            return realm.permitsProtocolClient(client);
        }
        return app != null && (app.enabled() || revoking)
                && ingress.snapshot().issuerBinding(appCode).filter(binding -> binding.issuer().equals(realm.getIssuer())
                        && binding.clientId().equals(client.getClientId())
                        && client.getResourceUris().contains(binding.audience().toASCIIString())).isPresent();
    }

    public record BoundIssuerContext(TrustedRealmBO realm, TenantIngressRequestContextVO ingress,
            boolean revoking, AuthorizationServerSettings settings) implements AuthorizationServerContext {
        @Override public String getIssuer() { return realm.getIssuer().toASCIIString(); }
        @Override public AuthorizationServerSettings getAuthorizationServerSettings() { return settings; }
    }
}

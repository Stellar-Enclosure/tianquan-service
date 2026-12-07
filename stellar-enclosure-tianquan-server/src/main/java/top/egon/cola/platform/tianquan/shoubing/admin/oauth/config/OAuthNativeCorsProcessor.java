package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsProcessor;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthBrowserInteractionComponent;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.support.OAuthTenantProtocol;

/** Adds the bounded native preflight contract to Spring's existing CORS processing. */
@Slf4j
@RequiredArgsConstructor
public final class OAuthNativeCorsProcessor implements CorsProcessor {
    private static final Map<String, String> RESOURCES = Map.of(
            "oauth2/token", "POST", "userinfo", "GET",
            ".well-known/openid-configuration", "GET", ".well-known/jwks.json", "GET");
    private static final Set<String> HEADERS = Set.of("authorization", "content-type");

    @Qualifier("oauthDefaultCorsProcessor")
    private final CorsProcessor delegate;

    public static boolean isNativePreflight(HttpServletRequest request) {
        return "OPTIONS".equals(request.getMethod()) && resourceMethod(request) != null;
    }

    private static String path(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length());
    }

    private static String resourceMethod(HttpServletRequest request) {
        String path = path(request);
        if (OAuthTenantProtocol.ingress(request).isPresent()) {
            return RESOURCES.get(path.substring(1));
        }
        if (!path.startsWith("/tenants/")) { return null; }
        int separator = path.indexOf('/', 9);
        return separator < 0 ? null : RESOURCES.get(path.substring(separator + 1));
    }

    @Override
    public boolean processRequest(CorsConfiguration configuration, HttpServletRequest request,
            HttpServletResponse response) throws IOException {
        List<String> origins = Collections.list(request.getHeaders("Origin"));
        var ingress = OAuthTenantProtocol.ingress(request);
        if (ingress.isPresent() && origins.size() > 1) {
            return reject(response);
        }
        if (isNativePreflight(request)) {
            String path = path(request);
            List<String> methods = Collections.list(request.getHeaders("Access-Control-Request-Method"));
            if ((ingress.isEmpty() && !canonicalTenant(path.substring(9, path.indexOf('/', 9))))
                    || origins.size() != 1 || origins.getFirst().length() > 2048
                    || methods.size() != 1 || !resourceMethod(request).equals(methods.getFirst())
                    || configuration == null || configuration.getAllowedOrigins() == null
                    || !configuration.getAllowedOrigins().contains(origins.getFirst())
                    || !validRequestedHeaders(request)) {
                return reject(response);
            }
        }
        return delegate.processRequest(configuration, request, response);
    }

    public static CorsConfiguration originConfiguration(HttpServletRequest request, OAuthPortalProperties portals) {
        var ingress = OAuthTenantProtocol.ingress(request).orElse(null);
        if (ingress == null) { return null; }
        String path = path(request);
        var cors = new CorsConfiguration();
        if ("/logout".equals(path) && OAuthBrowserInteractionComponent.portalLogoutRequest(request)) {
            var realm = OAuthTenantProtocol.boundRealm(request);
            var portal = realm == null ? null : portals.session(realm);
            cors.setAllowedOrigins(portal != null && ingress.snapshot().allowedOrigins().contains(portal.origin())
                    ? List.of(portal.origin()) : List.of());
            cors.setAllowedMethods(List.of("GET", "POST"));
            cors.setAllowedHeaders(List.of("Accept", "Content-Type"));
            cors.setAllowCredentials(true);
            return cors;
        }
        String method = resourceMethod(request);
        if ("/oauth2/revoke".equals(path)) { method = "POST"; }
        if ("/.well-known/oauth-authorization-server".equals(path)) { method = "GET"; }
        if (method == null) { return null; }
        cors.setAllowedOrigins(List.copyOf(ingress.snapshot().allowedOrigins()));
        cors.setAllowedMethods(List.of(method));
        cors.setAllowedHeaders(List.of("Authorization", "Content-Type"));
        cors.setAllowCredentials(false);
        cors.setMaxAge(600L);
        return cors;
    }

    private static boolean canonicalTenant(String tenant) {
        if (!tenant.matches("[1-9][0-9]{0,18}")) { return false; }
        try { return Long.parseLong(tenant) > 0; }
        catch (NumberFormatException invalid) { return false; }
    }

    private static boolean validRequestedHeaders(HttpServletRequest request) {
        List<String> values = Collections.list(request.getHeaders("Access-Control-Request-Headers"));
        if (values.isEmpty()) { return true; }
        if (values.size() != 1) { return false; }
        String[] headers = values.getFirst().split(",", 17);
        if (headers.length > 16) { return false; }
        Set<String> seen = new HashSet<>();
        for (String item : headers) {
            String header = item.trim();
            String normalized = header.toLowerCase(java.util.Locale.ROOT);
            if (header.length() > 64 || !header.matches("[!#$%&'*+.^_`|~0-9A-Za-z-]+")
                    || !HEADERS.contains(normalized) || !seen.add(normalized)) { return false; }
        }
        return true;
    }

    public static boolean reject(HttpServletResponse response) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("text/plain");
        response.setHeader("Cache-Control", "no-store");
        response.getWriter().write("Invalid CORS request");
        return false;
    }
}

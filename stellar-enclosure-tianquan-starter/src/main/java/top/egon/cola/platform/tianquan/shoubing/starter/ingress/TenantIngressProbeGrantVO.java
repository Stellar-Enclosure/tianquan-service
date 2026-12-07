package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressPreloadAckQueryDTO;

/** Short-lived request challenge for the approved, authenticated read-only probe paths. */
record TenantIngressProbeGrantVO(String nonce, String digest, Instant expiresAt) {
    static final String NONCE_HEADER = "X-Stellar-Entry-Probe";
    static final String DIGEST_HEADER = "X-Stellar-Entry-Probe-Digest";
    static final String EXPIRES_HEADER = "X-Stellar-Entry-Probe-Expires";
    static final String ECHO_NONCE_HEADER = "X-Stellar-Entry-Probe-Nonce";
    static final String ECHO_DIGEST_HEADER = "X-Stellar-Entry-Digest";
    static final List<String> REQUEST_HEADERS = List.of(NONCE_HEADER, DIGEST_HEADER, EXPIRES_HEADER);
    private static final Pattern NONCE = Pattern.compile(TenantIngressPreloadAckQueryDTO.UUID_PATTERN);
    static final Duration MAX_LIFETIME = Duration.ofSeconds(5);
    private static final Set<String> OIDC_PATHS =
            Set.of("/.well-known/openid-configuration", "/.well-known/jwks.json");

    static boolean present(HttpServletRequest request) {
        return REQUEST_HEADERS.stream().anyMatch(header -> request.getHeaders(header).hasMoreElements());
    }

    static boolean permittedRoute(HttpServletRequest request, TenantIngressRoutePolicy.RouteVO route) {
        return "GET".equals(request.getMethod()) && request.getQueryString() == null
                && request.getContentLengthLong() <= 0 && request.getHeader("Transfer-Encoding") == null
                && route != null
                && (route.kind() == TenantIngressRouteKindEnum.PUBLIC_CONFIG
                || route.kind() == TenantIngressRouteKindEnum.OAUTH_PROTOCOL
                && OIDC_PATHS.contains(route.manifestPath()));
    }

    static TenantIngressProbeGrantVO parse(HttpServletRequest request) {
        String nonce = single(request, NONCE_HEADER);
        String digest = single(request, DIGEST_HEADER);
        String rawExpiry = single(request, EXPIRES_HEADER);
        if (!NONCE.matcher(nonce).matches() || rawExpiry.length() > 35) {
            throw invalid();
        }
        TenantIngressFormats.requireDigest(digest);
        try {
            Instant expiry = Instant.parse(rawExpiry);
            if (!expiry.toString().equals(rawExpiry)) {
                throw invalid();
            }
            return new TenantIngressProbeGrantVO(nonce, digest, expiry);
        } catch (DateTimeParseException failure) {
            throw invalid();
        }
    }

    boolean freshAt(Instant now) {
        return expiresAt.isAfter(now) && Duration.between(now, expiresAt).compareTo(MAX_LIFETIME) <= 0;
    }

    private static String single(HttpServletRequest request, String name) {
        List<String> values = Collections.list(request.getHeaders(name));
        if (values.size() != 1 || values.getFirst().isEmpty()) {
            throw invalid();
        }
        return values.getFirst();
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid tenant ingress probe challenge");
    }
}

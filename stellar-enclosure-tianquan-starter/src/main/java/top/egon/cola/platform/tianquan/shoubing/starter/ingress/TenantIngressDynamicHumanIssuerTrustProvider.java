package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import top.egon.cola.platform.tianquan.shoubing.starter.security.DynamicHumanIssuerTrustProvider;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;

/**
 * Downstream dynamic human-issuer trust provider backed by verified {@link TenantIngressSnapshotLeaseStore}
 * entries and a bounded in-memory JWKS cache fetched from Tianquan's internal authority base URI.
 */
final class TenantIngressDynamicHumanIssuerTrustProvider implements DynamicHumanIssuerTrustProvider {
    private static final Logger LOG = LoggerFactory.getLogger(TenantIngressDynamicHumanIssuerTrustProvider.class);
    private static final Duration CACHE_TTL = Duration.ofMinutes(5);
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(3);
    private static final int MAX_CACHE = 256;

    private final TenantIngressSnapshotLeaseStore store;
    private final URI authorityBaseUri;
    private final Clock clock;
    private final HttpClient http;
    private final ConcurrentMap<String, CachedJwkSet> cache = new ConcurrentHashMap<>();

    TenantIngressDynamicHumanIssuerTrustProvider(TenantIngressSnapshotLeaseStore store, URI authorityBaseUri, Clock clock) {
        this.store = store;
        this.authorityBaseUri = authorityBaseUri;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.http = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public Optional<ResolvedDynamicIssuer> resolve(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            return Optional.empty();
        }
        URI issuerUri;
        try {
            issuerUri = URI.create(issuer);
        } catch (IllegalArgumentException invalid) {
            return Optional.empty();
        }
        if (!TenantIngressFormats.humanIssuer(issuerUri)) {
            return Optional.empty();
        }
        var snapshot = store.findActiveByHumanIssuer(issuer).orElse(null);
        if (snapshot == null) {
            return Optional.empty();
        }
        String tenantId = snapshot.identityTenantId();
        URI jwksUri = issuerUri.resolve("/.well-known/jwks.json");
        var trusted = new TrustedIssuerRegistry.TrustedIssuerVO(
                issuerUri, jwksUri, "tenant:" + tenantId, TrustedIssuerRegistry.RealmType.TENANT,
                tenantId, TrustedIssuerRegistry.Status.ACTIVE, 1L);
        JWKSource<SecurityContext> jwkSource = (JWKSelector selector, SecurityContext ctx) -> {
            JWKSet jwkSet = fetchCached(tenantId, jwksUri);
            List<JWK> selected = selector.select(jwkSet);
            if (selected.isEmpty()) {
                // Force one refresh on unknown kid (key rotation)
                cache.remove(tenantId);
                selected = selector.select(fetchCached(tenantId, jwksUri));
            }
            return selected;
        };
        return Optional.of(new ResolvedDynamicIssuer(trusted, jwkSource));
    }

    private JWKSet fetchCached(String tenantId, URI publicJwksUri) throws KeySourceException {
        Instant now = clock.instant();
        CachedJwkSet existing = cache.get(tenantId);
        if (existing != null && existing.expiresAt().isAfter(now)) {
            return existing.jwkSet();
        }
        URI targetUri = authorityBaseUri != null
                ? authorityBaseUri.resolve("/tenants/" + tenantId + "/.well-known/jwks.json")
                : publicJwksUri;
        try {
            var request = HttpRequest.newBuilder(targetUri)
                    .GET()
                    .timeout(HTTP_TIMEOUT)
                    .header("Accept", "application/json")
                    .build();
            var response = http.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                LOG.warn("Dynamic tenant JWKS returned HTTP {} from {}", response.statusCode(), targetUri);
                throw new KeySourceException("Dynamic tenant JWKS returned HTTP " + response.statusCode());
            }
            JWKSet parsed = JWKSet.parse(response.body());
            if (cache.size() >= MAX_CACHE) {
                cache.clear();
            }
            cache.put(tenantId, new CachedJwkSet(parsed, now.plus(CACHE_TTL)));
            return parsed;
        } catch (KeySourceException failure) {
            throw failure;
        } catch (Exception failure) {
            LOG.warn("Failed to fetch dynamic tenant JWKS from {}: {}", targetUri, failure.getMessage());
            throw new KeySourceException("Failed to fetch dynamic tenant JWKS", failure);
        }
    }

    private record CachedJwkSet(JWKSet jwkSet, Instant expiresAt) { }
}

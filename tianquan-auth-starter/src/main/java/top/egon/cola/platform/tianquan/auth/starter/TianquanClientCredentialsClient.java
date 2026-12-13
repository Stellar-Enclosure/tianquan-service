package top.egon.cola.platform.tianquan.auth.starter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OAuth2 {@code client_credentials} token manager for service-to-service communication.
 * Acquires 30-minute JWT service tokens from Tianquan {@code /oauth2/token}, caches them in memory,
 * and proactively refreshes when less than 20% of lifetime remains.
 */
@Slf4j
public class TianquanClientCredentialsClient {

    public static final String HEADER_TENANT_ID = "X-Tenant-Id";
    public static final String HEADER_TENANT_CODE = "X-Tenant-Code";
    public static final String HEADER_ACTING_USER_ID = "X-Acting-User-Id";

    private record CachedToken(String accessToken, Instant issuedAt, Instant expiresAt, Instant refreshAfter) {
    }

    private final TianquanAuthProperties properties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Clock clock;
    private final ConcurrentHashMap<String, CachedToken> cache = new ConcurrentHashMap<>();

    public TianquanClientCredentialsClient(
            TianquanAuthProperties properties,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.httpClient = TianquanJwtVerifier.buildHttpClient(properties.getTrustCertPath());
    }

    public String getAccessToken(String audience, Collection<String> scopes) {
        Collection<String> effScopes = (scopes == null || scopes.isEmpty())
                ? properties.getClient().getDefaultScopes()
                : scopes;
        TreeSet<String> sortedScopes = new TreeSet<>();
        if (effScopes != null) {
            for (String s : effScopes) {
                if (s != null && !s.isBlank()) {
                    sortedScopes.add(s.trim());
                }
            }
        }
        String effAud = audience == null ? "" : audience.trim();
        String cacheKey = effAud + "|" + String.join(" ", sortedScopes);
        Instant now = clock.instant();

        CachedToken existing = cache.get(cacheKey);
        if (existing != null && now.isBefore(existing.refreshAfter())) {
            return existing.accessToken();
        }

        synchronized (this) {
            now = clock.instant();
            existing = cache.get(cacheKey);
            if (existing != null && now.isBefore(existing.refreshAfter())) {
                return existing.accessToken();
            }
            try {
                CachedToken fresh = fetchToken(effAud, String.join(" ", sortedScopes), now);
                cache.put(cacheKey, fresh);
                return fresh.accessToken();
            } catch (RuntimeException ex) {
                if (existing != null && now.plusSeconds(10).isBefore(existing.expiresAt())) {
                    log.warn("Tianquan client_credentials refresh failed, using still-valid cached token: {}", ex.getMessage());
                    return existing.accessToken();
                }
                throw ex;
            }
        }
    }

    public Map<String, String> buildOutboundHeaders(
            String audience,
            Collection<String> scopes,
            Long tenantId,
            String tenantCode,
            Long actingUserId
    ) {
        String token = getAccessToken(audience, scopes);
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", "Bearer " + token);
        if (tenantId != null && tenantId > 0L) {
            headers.put(HEADER_TENANT_ID, String.valueOf(tenantId));
        }
        if (tenantCode != null && !tenantCode.isBlank()) {
            headers.put(HEADER_TENANT_CODE, tenantCode.trim());
        }
        if (actingUserId != null && actingUserId > 0L) {
            headers.put(HEADER_ACTING_USER_ID, String.valueOf(actingUserId));
        }
        return headers;
    }

    private CachedToken fetchToken(String audience, String scopeStr, Instant now) {
        String clientId = properties.getClient().getClientId();
        String clientSecret = properties.getClient().getClientSecret();
        if (clientId == null || clientId.isBlank() || clientSecret == null || clientSecret.isBlank()) {
            throw new IllegalStateException("tianquan.auth.client.client-id and client-secret must be configured");
        }
        String basic = Base64.getEncoder().encodeToString(
                (URLEncoder.encode(clientId.trim(), StandardCharsets.UTF_8)
                        + ":"
                        + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8))
                        .getBytes(StandardCharsets.UTF_8)
        );
        StringBuilder form = new StringBuilder("grant_type=client_credentials");
        if (!scopeStr.isBlank()) {
            form.append("&scope=").append(URLEncoder.encode(scopeStr, StandardCharsets.UTF_8));
        }
        if (!audience.isBlank()) {
            form.append("&audience=").append(URLEncoder.encode(audience, StandardCharsets.UTF_8));
        }

        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(properties.getTokenUri()))
                    .header("Authorization", "Basic " + basic)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(5))
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() != 200) {
                throw new IllegalStateException("Tianquan /oauth2/token returned HTTP " + resp.statusCode());
            }
            JsonNode root = objectMapper.readTree(resp.body());
            String accessToken = root.path("access_token").asText("");
            long expiresIn = root.path("expires_in").asLong(1800L);
            if (accessToken.isBlank()) {
                throw new IllegalStateException("Tianquan /oauth2/token response missing access_token");
            }
            long refreshWindow = Math.max(30L, (long) (expiresIn * 0.8));
            return new CachedToken(
                    accessToken,
                    now,
                    now.plusSeconds(expiresIn),
                    now.plusSeconds(refreshWindow)
            );
        } catch (RuntimeException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to acquire Tianquan client_credentials token", ex);
        }
    }
}

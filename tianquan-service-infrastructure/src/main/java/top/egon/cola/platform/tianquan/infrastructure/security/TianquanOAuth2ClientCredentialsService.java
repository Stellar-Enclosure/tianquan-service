package top.egon.cola.platform.tianquan.infrastructure.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.common.TianquanOAuth2Exception;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Authenticates OAuth2 {@code client_credentials} requests and issues RS256 service JWTs.
 * Service tokens are verified locally by downstream services via JWKS and are NOT stored in Redis.
 */
@Slf4j
@Component("tianquanOAuth2ClientCredentialsService")
public class TianquanOAuth2ClientCredentialsService {

    private record RegisteredServiceClient(
            String clientId,
            String secretHash,
            Set<String> allowedScopes,
            Set<String> allowedAudiences,
            Duration accessTokenTtl
    ) {
    }

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final ObjectMapper objectMapper;
    private final TianquanJwtIssuerService jwtIssuer;
    private final Path bootstrapClientsFile;

    public TianquanOAuth2ClientCredentialsService(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            ObjectMapper objectMapper,
            TianquanJwtIssuerService jwtIssuer,
            @Value("${tianquan.jwt.service-clients-file:/etc/stellar/jwt-signing/service-clients.json}") String bootstrapClientsPath
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.objectMapper = objectMapper;
        this.jwtIssuer = jwtIssuer;
        this.bootstrapClientsFile = (bootstrapClientsPath == null || bootstrapClientsPath.isBlank())
                ? null
                : Path.of(bootstrapClientsPath.trim());
    }

    public static String sha256V2Hash(String rawSecret) {
        return "{sha256-v2}" + sha256Hex(rawSecret);
    }

    public static String sha256Hex(String rawSecret) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(rawSecret.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (Exception ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public Map<String, Object> issueToken(
            String grantType,
            String clientId,
            String clientSecret,
            String requestedScope,
            String requestedAudience
    ) {
        if (!"client_credentials".equals(grantType)) {
            throw new TianquanOAuth2Exception(400, "unsupported_grant_type", "Only grant_type=client_credentials is supported on /oauth2/token");
        }
        if (clientId == null || clientId.isBlank() || clientSecret == null || clientSecret.isBlank()) {
            throw new TianquanOAuth2Exception(401, "invalid_client", "Missing client_id or client_secret");
        }

        RegisteredServiceClient client = loadClient(clientId.trim());
        if (client == null || !verifySecret(clientSecret, client.secretHash())) {
            throw new TianquanOAuth2Exception(401, "invalid_client", "Invalid client credentials");
        }

        Set<String> effectiveScopes = resolveScopes(requestedScope, client.allowedScopes());
        List<String> effectiveAudiences = resolveAudiences(requestedAudience, client.allowedAudiences());

        TianquanJwtIssuerService.IssuedServiceTokenVO issued = jwtIssuer.issueClientCredentialsToken(
                client.clientId(),
                effectiveAudiences,
                effectiveScopes,
                client.accessTokenTtl()
        );

        Map<String, Object> resp = new LinkedHashMap<>();
        resp.put("access_token", issued.accessToken());
        resp.put("token_type", "Bearer");
        resp.put("expires_in", issued.expiresInSec());
        if (!issued.scope().isEmpty()) {
            resp.put("scope", issued.scope());
        }
        return resp;
    }

    private RegisteredServiceClient loadClient(String clientId) {
        RegisteredServiceClient fromFile = loadFromBootstrapFile(clientId);
        if (fromFile != null) {
            return mergeDbGrantsIntoBootstrapClient(fromFile);
        }
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, client_id, client_type, secret_hash, grant_types, scopes, access_token_ttl, status "
                        + "FROM tq_oauth_client WHERE client_id = ? AND deleted = FALSE",
                clientId
        );
        if (rows.isEmpty()) {
            return null;
        }
        Map<String, Object> row = rows.getFirst();
        if (!"ACTIVE".equalsIgnoreCase(String.valueOf(row.get("status")))) {
            return null;
        }
        List<String> grantTypes = json.parseStringList(row.get("grant_types"));
        boolean supportsM2m = grantTypes.stream().anyMatch("client_credentials"::equalsIgnoreCase)
                || "CONFIDENTIAL_M2M".equalsIgnoreCase(String.valueOf(row.get("client_type")));
        if (!supportsM2m) {
            throw new TianquanOAuth2Exception(400, "unauthorized_client", "Client is not authorized for client_credentials");
        }
        String secretHash = row.get("secret_hash") == null ? "" : String.valueOf(row.get("secret_hash")).trim();
        if (secretHash.isEmpty()) {
            return null;
        }

        long internalId = ((Number) row.get("id")).longValue();
        Set<String> allowedScopes = new LinkedHashSet<>(splitScopes(row.get("scopes")));
        Set<String> allowedAudiences = new LinkedHashSet<>();

        List<Map<String, Object>> grants = jdbc.queryForList(
                "SELECT g.resource_server_code, g.scopes, rs.audience "
                        + "FROM tq_oauth_client_grant g "
                        + "LEFT JOIN tq_oauth_resource_server rs ON rs.code = g.resource_server_code AND rs.deleted = FALSE "
                        + "WHERE g.oauth_client_id = ?",
                internalId
        );
        for (Map<String, Object> g : grants) {
            Object sc = g.get("resource_server_code");
            if (sc != null && !String.valueOf(sc).isBlank()) {
                allowedAudiences.add(String.valueOf(sc).trim());
            }
            Object aud = g.get("audience");
            if (aud != null && !String.valueOf(aud).isBlank()) {
                allowedAudiences.add(String.valueOf(aud).trim());
            }
            allowedScopes.addAll(json.parseStringList(g.get("scopes")));
        }

        Duration ttl = parseDurationSeconds(
                row.get("access_token_ttl") == null ? "" : String.valueOf(row.get("access_token_ttl")),
                jwtIssuer.serviceAccessTtl()
        );
        return new RegisteredServiceClient(clientId, secretHash, allowedScopes, allowedAudiences, ttl);
    }

    private RegisteredServiceClient mergeDbGrantsIntoBootstrapClient(RegisteredServiceClient base) {
        try {
            List<Map<String, Object>> rows = jdbc.queryForList(
                    "SELECT id, scopes, status FROM tq_oauth_client WHERE client_id = ? AND deleted = FALSE",
                    base.clientId()
            );
            if (rows.isEmpty()) {
                return base;
            }
            Map<String, Object> row = rows.getFirst();
            if (!"ACTIVE".equalsIgnoreCase(String.valueOf(row.get("status")))) {
                return base;
            }
            Set<String> mergedScopes = new LinkedHashSet<>(base.allowedScopes());
            Set<String> mergedAudiences = new LinkedHashSet<>(base.allowedAudiences());
            mergedScopes.addAll(splitScopes(row.get("scopes")));

            long internalId = ((Number) row.get("id")).longValue();
            List<Map<String, Object>> grants = jdbc.queryForList(
                    "SELECT g.resource_server_code, g.scopes, rs.audience "
                            + "FROM tq_oauth_client_grant g "
                            + "LEFT JOIN tq_oauth_resource_server rs ON rs.code = g.resource_server_code AND rs.deleted = FALSE "
                            + "WHERE g.oauth_client_id = ?",
                    internalId
            );
            for (Map<String, Object> g : grants) {
                Object sc = g.get("resource_server_code");
                if (sc != null && !String.valueOf(sc).isBlank()) {
                    mergedAudiences.add(String.valueOf(sc).trim());
                }
                Object aud = g.get("audience");
                if (aud != null && !String.valueOf(aud).isBlank()) {
                    mergedAudiences.add(String.valueOf(aud).trim());
                }
                mergedScopes.addAll(json.parseStringList(g.get("scopes")));
            }
            return new RegisteredServiceClient(
                    base.clientId(),
                    base.secretHash(),
                    mergedScopes,
                    mergedAudiences,
                    base.accessTokenTtl()
            );
        } catch (Exception ex) {
            log.debug("Skipping DB M2M grant merge for {}: {}", base.clientId(), ex.getMessage());
            return base;
        }
    }

    private RegisteredServiceClient loadFromBootstrapFile(String clientId) {
        if (bootstrapClientsFile == null || !Files.isReadable(bootstrapClientsFile)) {
            return null;
        }
        try {
            JsonNode root = objectMapper.readTree(Files.readString(bootstrapClientsFile, StandardCharsets.UTF_8));
            JsonNode clients = root.isArray() ? root : root.path("clients");
            if (!clients.isArray()) {
                return null;
            }
            for (JsonNode c : clients) {
                if (clientId.equals(c.path("clientId").asText("").trim())) {
                    String hash = c.path("secretSha256").asText("").trim();
                    if (hash.isEmpty()) {
                        return null;
                    }
                    String normalizedHash = hash.startsWith("{") ? hash : "{sha256-v2}" + hash;
                    Set<String> scopes = new LinkedHashSet<>();
                    for (JsonNode s : c.path("scopes")) {
                        if (!s.asText("").isBlank()) {
                            scopes.add(s.asText().trim());
                        }
                    }
                    Set<String> audiences = new LinkedHashSet<>();
                    for (JsonNode a : c.path("audiences")) {
                        if (!a.asText("").isBlank()) {
                            audiences.add(a.asText().trim());
                        }
                    }
                    long ttlSec = c.path("ttlSeconds").asLong(jwtIssuer.serviceAccessTtl().getSeconds());
                    return new RegisteredServiceClient(clientId, normalizedHash, scopes, audiences, Duration.ofSeconds(Math.max(60L, ttlSec)));
                }
            }
        } catch (Exception ex) {
            log.warn("Failed to read service-clients.json from {}: {}", bootstrapClientsFile, ex.getMessage());
        }
        return null;
    }

    private static boolean verifySecret(String presented, String storedHash) {
        if (storedHash == null || storedHash.isBlank() || presented == null || presented.isBlank()) {
            return false;
        }
        if (storedHash.startsWith("{sha256-v2}")) {
            String expectedHex = storedHash.substring("{sha256-v2}".length()).trim().toLowerCase(Locale.ROOT);
            String actualHex = sha256Hex(presented).toLowerCase(Locale.ROOT);
            return MessageDigest.isEqual(
                    expectedHex.getBytes(StandardCharsets.UTF_8),
                    actualHex.getBytes(StandardCharsets.UTF_8)
            );
        }
        if (storedHash.startsWith("{noop}")) {
            String expected = storedHash.substring("{noop}".length());
            return MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8),
                    presented.getBytes(StandardCharsets.UTF_8)
            );
        }
        if (storedHash.startsWith("{sha256}")) {
            String legacy = "{sha256}" + Integer.toHexString(presented.hashCode());
            return MessageDigest.isEqual(
                    storedHash.getBytes(StandardCharsets.UTF_8),
                    legacy.getBytes(StandardCharsets.UTF_8)
            );
        }
        return false;
    }

    private static Set<String> resolveScopes(String requested, Set<String> allowed) {
        Set<String> reqSet = splitScopes(requested);
        if (reqSet.isEmpty()) {
            return allowed;
        }
        if (!allowed.isEmpty() && !allowed.containsAll(reqSet)) {
            throw new TianquanOAuth2Exception(400, "invalid_scope", "Requested scope exceeds client's authorized scopes");
        }
        return reqSet;
    }

    private static List<String> resolveAudiences(String requested, Set<String> allowed) {
        if (requested != null && !requested.isBlank()) {
            List<String> req = Arrays.stream(requested.trim().split("[\\s,]+"))
                    .filter(s -> !s.isBlank())
                    .toList();
            if (!allowed.isEmpty() && !allowed.containsAll(req)) {
                throw new TianquanOAuth2Exception(400, "invalid_target", "Requested audience exceeds client's authorized resource servers");
            }
            return req;
        }
        if (!allowed.isEmpty()) {
            return new ArrayList<>(allowed);
        }
        return List.of("stellar-internal");
    }

    private static Set<String> splitScopes(Object raw) {
        if (raw == null) {
            return Set.of();
        }
        String str = String.valueOf(raw).trim();
        if (str.isEmpty()) {
            return Set.of();
        }
        Set<String> set = new LinkedHashSet<>();
        for (String p : str.split("[\\s,]+")) {
            if (!p.isBlank()) {
                set.add(p.trim());
            }
        }
        return set;
    }

    private static Duration parseDurationSeconds(String raw, Duration fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        String s = raw.trim().toLowerCase(Locale.ROOT);
        try {
            if (s.endsWith("s")) {
                return Duration.ofSeconds(Math.max(60L, Long.parseLong(s.substring(0, s.length() - 1).trim())));
            }
            if (s.endsWith("m")) {
                return Duration.ofMinutes(Math.max(1L, Long.parseLong(s.substring(0, s.length() - 1).trim())));
            }
            return Duration.ofSeconds(Math.max(60L, Long.parseLong(s)));
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }
}

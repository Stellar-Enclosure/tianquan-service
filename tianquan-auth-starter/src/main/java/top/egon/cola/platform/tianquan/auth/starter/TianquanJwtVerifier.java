package top.egon.cola.platform.tianquan.auth.starter;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.extern.slf4j.Slf4j;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Verifies Tianquan RS256 JWTs locally using online JWKS with caching and auto-refresh on unknown {@code kid},
 * and validates User Access Tokens against the Redis {@code tq:auth:sess:{tid}:{uid}} channel session Hash.
 */
@Slf4j
public class TianquanJwtVerifier {

    public static final String TYP_ACCESS = "at+jwt";
    public static final String TYP_REFRESH = "refresh+jwt";
    public static final String CLAIM_SUB_TYPE = "sub_type";
    public static final String SUB_TYPE_USER = "USER";
    public static final String SUB_TYPE_CLIENT = "CLIENT";

    @FunctionalInterface
    public interface JwksKeySource {
        Map<String, RSAPublicKey> loadKeys() throws Exception;
    }

    private final TianquanAuthProperties properties;
    private final TianquanSessionStore sessionStore;
    private final JwksKeySource keySource;
    private final Clock clock;

    private volatile Map<String, RSAPublicKey> cachedKeys = Map.of();
    private volatile Instant cacheExpiresAt = Instant.EPOCH;
    private volatile Instant lastRefreshAttempt = Instant.EPOCH;
    private final Object refreshLock = new Object();

    public TianquanJwtVerifier(
            TianquanAuthProperties properties,
            TianquanSessionStore sessionStore,
            JwksKeySource keySource,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.sessionStore = Objects.requireNonNull(sessionStore, "sessionStore");
        this.keySource = Objects.requireNonNull(keySource, "keySource");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public static JwksKeySource createHttpJwksSource(String jwksUri, String trustCertPath) {
        HttpClient client = buildHttpClient(trustCertPath);
        URI uri = URI.create(jwksUri);
        return () -> {
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() != 200) {
                throw new IllegalStateException("JWKS endpoint returned HTTP " + resp.statusCode());
            }
            JWKSet jwkSet = JWKSet.parse(resp.body());
            Map<String, RSAPublicKey> keys = new LinkedHashMap<>();
            for (JWK jwk : jwkSet.getKeys()) {
                if (jwk instanceof RSAKey rsaKey && rsaKey.getKeyID() != null && !rsaKey.getKeyID().isBlank()) {
                    keys.put(rsaKey.getKeyID(), rsaKey.toRSAPublicKey());
                }
            }
            if (keys.isEmpty()) {
                throw new IllegalStateException("JWKS endpoint returned zero valid RSA public keys");
            }
            return Collections.unmodifiableMap(keys);
        };
    }

    /**
     * Fast unverified check whether a Bearer token is a JWT claiming Tianquan's configured issuer.
     * Used by composite security filter chains to route Tianquan tokens cleanly without intercepting legacy tokens.
     */
    public boolean isTianquanJwt(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            return false;
        }
        String trimmed = rawToken.trim();
        if (trimmed.indexOf('.') <= 0) {
            return false;
        }
        try {
            SignedJWT jwt = SignedJWT.parse(trimmed);
            String iss = jwt.getJWTClaimsSet().getIssuer();
            return properties.getIssuer().equals(iss);
        } catch (Exception ignored) {
            return false;
        }
    }

    public TianquanVerifiedJwtVO verifyAccessToken(String rawToken) {
        return verify(rawToken, TYP_ACCESS, true);
    }

    public TianquanVerifiedJwtVO verifyAccessTokenSignatureOnly(String rawToken) {
        return verify(rawToken, TYP_ACCESS, false);
    }

    public TianquanVerifiedJwtVO verifyRefreshTokenSignatureOnly(String rawToken) {
        return verify(rawToken, TYP_REFRESH, false);
    }

    private TianquanVerifiedJwtVO verify(String rawToken, String expectedTyp, boolean checkRedisSession) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new TianquanJwtVerificationException("TOKEN_MISSING", "缺少认证令牌");
        }
        final SignedJWT signedJwt;
        final JWTClaimsSet claims;
        try {
            signedJwt = SignedJWT.parse(rawToken.trim());
            claims = signedJwt.getJWTClaimsSet();
        } catch (Exception ex) {
            throw new TianquanJwtVerificationException("TOKEN_MALFORMED", "认证令牌格式无效", ex);
        }

        JWSHeader header = signedJwt.getHeader();
        if (!JWSAlgorithm.RS256.equals(header.getAlgorithm())) {
            throw new TianquanJwtVerificationException("TOKEN_ALG_UNSUPPORTED", "不支持的签名算法");
        }
        JOSEObjectType typ = header.getType();
        if (typ == null || !expectedTyp.equalsIgnoreCase(typ.getType())) {
            throw new TianquanJwtVerificationException("TOKEN_TYPE_INVALID", "令牌类型不匹配");
        }
        String kid = header.getKeyID();
        if (kid == null || kid.isBlank()) {
            throw new TianquanJwtVerificationException("TOKEN_KID_MISSING", "令牌缺少密钥标识");
        }

        RSAPublicKey publicKey = resolvePublicKey(kid);
        try {
            if (!signedJwt.verify(new RSASSAVerifier(publicKey))) {
                throw new TianquanJwtVerificationException("TOKEN_SIGNATURE_INVALID", "令牌签名校验失败");
            }
        } catch (TianquanJwtVerificationException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new TianquanJwtVerificationException("TOKEN_SIGNATURE_INVALID", "令牌签名校验异常", ex);
        }

        if (!properties.getIssuer().equals(claims.getIssuer())) {
            throw new TianquanJwtVerificationException("TOKEN_ISSUER_MISMATCH", "令牌签发方不匹配");
        }

        Instant now = clock.instant();
        Duration skew = properties.getClockSkew() != null ? properties.getClockSkew() : Duration.ofSeconds(30);
        Date expDate = claims.getExpirationTime();
        if (expDate == null || now.minus(skew).isAfter(expDate.toInstant())) {
            throw new TianquanJwtVerificationException("TOKEN_EXPIRED", "登录会话已过期，请重新登录");
        }
        Date nbfDate = claims.getNotBeforeTime();
        if (nbfDate != null && now.plus(skew).isBefore(nbfDate.toInstant())) {
            throw new TianquanJwtVerificationException("TOKEN_NOT_YET_VALID", "令牌尚未生效");
        }
        Date iatDate = claims.getIssueTime();
        Instant issuedAt = iatDate != null ? iatDate.toInstant() : now;
        String jti = claims.getJWTID();
        if (jti == null || jti.isBlank()) {
            throw new TianquanJwtVerificationException("TOKEN_JTI_MISSING", "令牌缺少唯一标识");
        }

        List<String> audience = claims.getAudience() != null ? List.copyOf(claims.getAudience()) : List.of();
        String subType = stringClaim(claims, CLAIM_SUB_TYPE);
        if (SUB_TYPE_CLIENT.equalsIgnoreCase(subType)) {
            if (!TYP_ACCESS.equals(expectedTyp)) {
                throw new TianquanJwtVerificationException("TOKEN_TYPE_INVALID", "客户端令牌不支持刷新");
            }
            String expectedAud = properties.getAudience();
            if (expectedAud != null && !expectedAud.isBlank() && !audience.contains(expectedAud.trim())) {
                throw new TianquanJwtVerificationException("TOKEN_AUDIENCE_MISMATCH", "服务令牌目标受众不匹配");
            }
            String clientId = stringClaim(claims, "client_id");
            if (clientId.isBlank()) {
                clientId = claims.getSubject() != null ? claims.getSubject().trim() : "";
            }
            if (clientId.isBlank()) {
                throw new TianquanJwtVerificationException("TOKEN_CLIENT_MISSING", "服务令牌缺少客户端标识");
            }
            Set<String> scopes = parseScopes(claims.getClaim("scope"));
            return new TianquanVerifiedJwtVO(
                    TianquanVerifiedJwtVO.TokenKind.SERVICE_ACCESS,
                    jti,
                    claims.getIssuer(),
                    audience,
                    issuedAt,
                    expDate.toInstant(),
                    null,
                    longClaimOrNull(claims, "tid"),
                    stringClaim(claims, "tcode"),
                    null,
                    null,
                    null,
                    false,
                    null,
                    null,
                    List.of(),
                    clientId,
                    scopes
            );
        }

        // User token (USER_ACCESS or USER_REFRESH)
        Long userId = parsePositiveLong(claims.getSubject());
        Long tenantId = longClaimOrNull(claims, "tid");
        String tenantCode = stringClaim(claims, "tcode");
        String sid = stringClaim(claims, "sid");
        String channel = TianquanChannelNormalizer.normalize(stringClaim(claims, "ch"));
        if (userId == null || userId <= 0L || tenantId == null || tenantId <= 0L || sid.isBlank()) {
            throw new TianquanJwtVerificationException("TOKEN_CLAIMS_INVALID", "用户令牌主体声明不完整");
        }

        if (checkRedisSession && TYP_ACCESS.equals(expectedTyp)) {
            final boolean active;
            try {
                active = sessionStore.isAccessTokenActive(tenantId, userId, channel, jti, now.getEpochSecond());
            } catch (Exception ex) {
                log.error("Redis session verification error for tid={} uid={} ch={}: {}",
                        tenantId, userId, channel, ex.getMessage());
                throw new TianquanJwtVerificationException("SESSION_STORE_UNAVAILABLE", "会话校验服务暂不可用", ex);
            }
            if (!active) {
                throw new TianquanJwtVerificationException("SESSION_REVOKED", "登录会话已失效或在其他设备登录，请重新登录");
            }
        }

        String username = stringClaim(claims, "uname");
        boolean superAdmin = Boolean.TRUE.equals(claims.getClaim("sa"));
        Long staffId = longClaimOrNull(claims, "staff_id");
        Long orgId = longClaimOrNull(claims, "org_id");
        List<String> roles = stringListClaim(claims, "roles");

        TianquanVerifiedJwtVO.TokenKind kind = TYP_REFRESH.equals(expectedTyp)
                ? TianquanVerifiedJwtVO.TokenKind.USER_REFRESH
                : TianquanVerifiedJwtVO.TokenKind.USER_ACCESS;

        return new TianquanVerifiedJwtVO(
                kind,
                jti,
                claims.getIssuer(),
                audience,
                issuedAt,
                expDate.toInstant(),
                userId,
                tenantId,
                tenantCode,
                sid,
                channel,
                username,
                superAdmin,
                staffId,
                orgId,
                roles,
                null,
                Set.of()
        );
    }

    private RSAPublicKey resolvePublicKey(String kid) {
        Instant now = clock.instant();
        Map<String, RSAPublicKey> snapshot = this.cachedKeys;
        if (now.isBefore(this.cacheExpiresAt)) {
            RSAPublicKey key = snapshot.get(kid);
            if (key != null) {
                return key;
            }
        }
        synchronized (refreshLock) {
            now = clock.instant();
            if (now.isBefore(this.cacheExpiresAt)) {
                RSAPublicKey existing = this.cachedKeys.get(kid);
                if (existing != null) {
                    return existing;
                }
            }
            Duration minInterval = properties.getJwksRefreshMinInterval() != null
                    ? properties.getJwksRefreshMinInterval()
                    : Duration.ofSeconds(5);
            boolean canRefresh = this.cachedKeys.isEmpty()
                    || !now.isBefore(this.cacheExpiresAt)
                    || !now.isBefore(this.lastRefreshAttempt.plus(minInterval));
            if (canRefresh) {
                this.lastRefreshAttempt = now;
                try {
                    Map<String, RSAPublicKey> loaded = keySource.loadKeys();
                    if (loaded != null && !loaded.isEmpty()) {
                        this.cachedKeys = loaded;
                        Duration ttl = properties.getJwksCacheTtl() != null
                                ? properties.getJwksCacheTtl()
                                : Duration.ofMinutes(10);
                        this.cacheExpiresAt = now.plus(ttl);
                    }
                } catch (Exception ex) {
                    log.warn("Failed to refresh Tianquan JWKS keys (falling back to cached keys if present): {}", ex.getMessage());
                }
            }
            RSAPublicKey resolved = this.cachedKeys.get(kid);
            if (resolved == null) {
                throw new TianquanJwtVerificationException("TOKEN_KID_UNKNOWN", "未找到匹配的签名公钥: " + kid);
            }
            return resolved;
        }
    }

    private static String stringClaim(JWTClaimsSet claims, String name) {
        Object val = claims.getClaim(name);
        return val == null ? "" : String.valueOf(val).trim();
    }

    private static Long longClaimOrNull(JWTClaimsSet claims, String name) {
        Object val = claims.getClaim(name);
        if (val instanceof Number n) {
            return n.longValue();
        }
        if (val instanceof String s && !s.isBlank()) {
            return parsePositiveLong(s.trim());
        }
        return null;
    }

    private static Long parsePositiveLong(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static List<String> stringListClaim(JWTClaimsSet claims, String name) {
        Object val = claims.getClaim(name);
        if (val instanceof List<?> list) {
            return list.stream().filter(Objects::nonNull).map(o -> String.valueOf(o).trim()).filter(s -> !s.isEmpty()).toList();
        }
        return List.of();
    }

    private static Set<String> parseScopes(Object raw) {
        if (raw instanceof String s && !s.isBlank()) {
            return Arrays.stream(s.trim().split("\\s+"))
                    .filter(part -> !part.isBlank())
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }
        if (raw instanceof List<?> list) {
            return list.stream()
                    .filter(Objects::nonNull)
                    .map(o -> String.valueOf(o).trim())
                    .filter(part -> !part.isBlank())
                    .collect(Collectors.toCollection(LinkedHashSet::new));
        }
        return Set.of();
    }

    public static HttpClient buildHttpClient(String trustCertPath) {
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
        if (trustCertPath != null && !trustCertPath.isBlank()) {
            Path p = Path.of(trustCertPath.trim());
            if (Files.isReadable(p)) {
                try {
                    byte[] pem = Files.readAllBytes(p);
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                    ks.load(null, null);
                    int i = 0;
                    for (Certificate cert : cf.generateCertificates(new ByteArrayInputStream(pem))) {
                        ks.setCertificateEntry("stellar-ca-" + (++i), cert);
                    }
                    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    tmf.init(ks);
                    SSLContext ssl = SSLContext.getInstance("TLS");
                    ssl.init(null, tmf.getTrustManagers(), null);
                    builder.sslContext(ssl);
                } catch (Exception ex) {
                    log.warn("Could not load custom CA bundle at {}: {}", trustCertPath, ex.getMessage());
                }
            }
        }
        return builder.build();
    }
}

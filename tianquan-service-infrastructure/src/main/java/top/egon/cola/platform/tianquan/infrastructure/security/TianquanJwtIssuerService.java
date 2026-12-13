package top.egon.cola.platform.tianquan.infrastructure.security;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthProperties;
import top.egon.cola.platform.tianquan.auth.starter.TianquanChannelNormalizer;
import top.egon.cola.platform.tianquan.auth.starter.TianquanJwtVerifier;
import top.egon.cola.platform.tianquan.domain.security.JwksKeyGenerator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Authoritative RS256 JWT issuer and JWKS publisher for Tianquan unified authentication.
 * Loads private keys from a mounted Kubernetes Secret file ({@code keys.json}), derives matching
 * RFC 7517 / RFC 7518 RSA public keys, supports zero-downtime Secret hot reload, and provides
 * an ephemeral RSA-2048 fallback for local development and unit tests.
 */
@Slf4j
@Component("tianquanJwtIssuerService")
public class TianquanJwtIssuerService {

    public record SigningKeyEntry(
            String kid,
            String status,
            RSAPrivateKey privateKey,
            RSAPublicKey publicKey,
            Map<String, Object> publicJwk,
            Instant createdAt,
            String source
    ) {
    }

    public record IssuedUserTokensVO(
            String sessionId,
            String channel,
            String accessToken,
            String accessJti,
            Instant accessExpiresAt,
            long accessExpiresInSec,
            String refreshToken,
            String refreshJti,
            Instant refreshExpiresAt,
            long refreshExpiresInSec
    ) {
    }

    public record IssuedServiceTokenVO(
            String accessToken,
            String jti,
            Instant expiresAt,
            long expiresInSec,
            String scope
    ) {
    }

    private final TianquanAuthProperties authProperties;
    private final ObjectMapper objectMapper;
    private final Path keysFile;
    private final boolean ephemeralFallback;
    private final Duration userAccessTtl;
    private final Duration userRefreshTtl;
    private final Duration serviceAccessTtl;
    private final Clock clock = Clock.systemUTC();

    private volatile List<SigningKeyEntry> loadedKeys = List.of();
    private volatile long lastFileCheckMillis = 0L;
    private volatile long lastModifiedMillis = -1L;

    public TianquanJwtIssuerService(
            TianquanAuthProperties authProperties,
            ObjectMapper objectMapper,
            @Value("${tianquan.jwt.keys-file:/etc/stellar/jwt-signing/keys.json}") String keysFilePath,
            @Value("${tianquan.jwt.ephemeral-fallback:true}") boolean ephemeralFallback,
            @Value("${tianquan.jwt.user-access-ttl:15m}") Duration userAccessTtl,
            @Value("${tianquan.jwt.user-refresh-ttl:7d}") Duration userRefreshTtl,
            @Value("${tianquan.jwt.service-access-ttl:30m}") Duration serviceAccessTtl
    ) {
        this.authProperties = authProperties;
        this.objectMapper = objectMapper;
        this.keysFile = (keysFilePath == null || keysFilePath.isBlank()) ? null : Path.of(keysFilePath.trim());
        this.ephemeralFallback = ephemeralFallback;
        this.userAccessTtl = userAccessTtl != null ? userAccessTtl : Duration.ofMinutes(15);
        this.userRefreshTtl = userRefreshTtl != null ? userRefreshTtl : Duration.ofDays(7);
        this.serviceAccessTtl = serviceAccessTtl != null ? serviceAccessTtl : Duration.ofMinutes(30);
        reloadIfNeeded(true);
    }

    public Duration userAccessTtl() {
        return userAccessTtl;
    }

    public Duration userRefreshTtl() {
        return userRefreshTtl;
    }

    public Duration serviceAccessTtl() {
        return serviceAccessTtl;
    }

    public Map<String, RSAPublicKey> verificationPublicKeys() {
        reloadIfNeeded(false);
        Map<String, RSAPublicKey> map = new LinkedHashMap<>();
        for (SigningKeyEntry entry : loadedKeys) {
            map.put(entry.kid(), entry.publicKey());
        }
        return Collections.unmodifiableMap(map);
    }

    public Map<String, Object> publicJwks() {
        reloadIfNeeded(false);
        List<Map<String, Object>> jwks = loadedKeys.stream()
                .map(SigningKeyEntry::publicJwk)
                .toList();
        return Map.of("keys", jwks);
    }

    public List<Map<String, Object>> listSigningKeyMetadata() {
        reloadIfNeeded(false);
        List<Map<String, Object>> out = new ArrayList<>();
        long idx = 1L;
        for (SigningKeyEntry e : loadedKeys) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", idx++);
            m.put("kid", e.kid());
            m.put("algorithm", "RS256");
            m.put("use", "sig");
            m.put("keyStatus", e.status());
            m.put("source", e.source());
            m.put("publicJwk", e.publicJwk());
            m.put("createdAt", e.createdAt().toString());
            out.add(m);
        }
        return out;
    }

    public IssuedUserTokensVO issueUserTokenPair(
            long tenantId,
            String tenantCode,
            long userId,
            String username,
            boolean superAdmin,
            Long staffId,
            Long orgId,
            List<String> roles,
            String sessionId,
            String rawChannel,
            String fixedAtJti,
            String fixedRtJti,
            Instant fixedAtExp,
            Instant fixedRtExp
    ) {
        SigningKeyEntry active = requireActiveKey();
        Instant now = clock.instant();
        String effSid = (sessionId == null || sessionId.isBlank())
                ? "sid_" + UUID.randomUUID().toString().replace("-", "")
                : sessionId.trim();
        String channel = TianquanChannelNormalizer.normalize(rawChannel);
        String atJti = (fixedAtJti == null || fixedAtJti.isBlank())
                ? "at_" + UUID.randomUUID().toString().replace("-", "")
                : fixedAtJti.trim();
        String rtJti = (fixedRtJti == null || fixedRtJti.isBlank())
                ? "rt_" + UUID.randomUUID().toString().replace("-", "")
                : fixedRtJti.trim();

        Instant atExp = fixedAtExp != null ? fixedAtExp : now.plus(userAccessTtl);
        Instant rtExp = fixedRtExp != null ? fixedRtExp : now.plus(userRefreshTtl);
        long atTtlSec = Math.max(1L, Duration.between(now, atExp).getSeconds());
        long rtTtlSec = Math.max(1L, Duration.between(now, rtExp).getSeconds());

        String accessJwt = signUserToken(
                active, TianquanJwtVerifier.TYP_ACCESS, List.of("stellar-web"),
                atJti, now, atExp, tenantId, tenantCode, userId, username, superAdmin,
                staffId, orgId, roles, effSid, channel
        );
        String refreshJwt = signUserToken(
                active, TianquanJwtVerifier.TYP_REFRESH, List.of("tianquan-auth"),
                rtJti, now, rtExp, tenantId, tenantCode, userId, username, superAdmin,
                staffId, orgId, List.of(), effSid, channel
        );

        return new IssuedUserTokensVO(
                effSid, channel, accessJwt, atJti, atExp, atTtlSec, refreshJwt, rtJti, rtExp, rtTtlSec
        );
    }

    public IssuedServiceTokenVO issueClientCredentialsToken(
            String clientId,
            List<String> audiences,
            Collection<String> scopes,
            Duration overrideTtl
    ) {
        SigningKeyEntry active = requireActiveKey();
        Instant now = clock.instant();
        Duration ttl = (overrideTtl != null && !overrideTtl.isNegative() && !overrideTtl.isZero())
                ? overrideTtl
                : serviceAccessTtl;
        Instant exp = now.plus(ttl);
        String jti = "m2m_" + UUID.randomUUID().toString().replace("-", "");
        String scopeStr = scopes == null ? "" : String.join(" ", scopes).trim();
        List<String> effAud = (audiences == null || audiences.isEmpty()) ? List.of("stellar-internal") : audiences;

        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .type(new JOSEObjectType(TianquanJwtVerifier.TYP_ACCESS))
                    .keyID(active.kid())
                    .build();
            JWTClaimsSet.Builder cb = new JWTClaimsSet.Builder()
                    .issuer(authProperties.getIssuer())
                    .subject(clientId)
                    .audience(effAud)
                    .jwtID(jti)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(exp))
                    .claim(TianquanJwtVerifier.CLAIM_SUB_TYPE, TianquanJwtVerifier.SUB_TYPE_CLIENT)
                    .claim("client_id", clientId);
            if (!scopeStr.isEmpty()) {
                cb.claim("scope", scopeStr);
            }
            SignedJWT jwt = new SignedJWT(header, cb.build());
            jwt.sign(new RSASSASigner(active.privateKey()));
            return new IssuedServiceTokenVO(jwt.serialize(), jti, exp, ttl.getSeconds(), scopeStr);
        } catch (Exception ex) {
            throw new IllegalStateException("签发服务间 JWT 失败: " + ex.getMessage(), ex);
        }
    }

    private String signUserToken(
            SigningKeyEntry active,
            String typ,
            List<String> audience,
            String jti,
            Instant now,
            Instant exp,
            long tenantId,
            String tenantCode,
            long userId,
            String username,
            boolean superAdmin,
            Long staffId,
            Long orgId,
            List<String> roles,
            String sid,
            String channel
    ) {
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .type(new JOSEObjectType(typ))
                    .keyID(active.kid())
                    .build();
            JWTClaimsSet.Builder cb = new JWTClaimsSet.Builder()
                    .issuer(authProperties.getIssuer())
                    .subject(String.valueOf(userId))
                    .audience(audience)
                    .jwtID(jti)
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(exp))
                    .claim(TianquanJwtVerifier.CLAIM_SUB_TYPE, TianquanJwtVerifier.SUB_TYPE_USER)
                    .claim("tid", tenantId)
                    .claim("tcode", tenantCode == null ? "" : tenantCode)
                    .claim("sid", sid)
                    .claim("ch", channel)
                    .claim("uname", username == null ? "" : username)
                    .claim("sa", superAdmin);
            if (staffId != null) {
                cb.claim("staff_id", staffId);
            }
            if (orgId != null) {
                cb.claim("org_id", orgId);
            }
            if (roles != null && !roles.isEmpty()) {
                cb.claim("roles", roles);
            }
            SignedJWT jwt = new SignedJWT(header, cb.build());
            jwt.sign(new RSASSASigner(active.privateKey()));
            return jwt.serialize();
        } catch (Exception ex) {
            throw new IllegalStateException("签发用户 JWT 失败: " + ex.getMessage(), ex);
        }
    }

    private SigningKeyEntry requireActiveKey() {
        reloadIfNeeded(false);
        for (SigningKeyEntry entry : loadedKeys) {
            if ("ACTIVE".equalsIgnoreCase(entry.status()) && entry.privateKey() != null) {
                return entry;
            }
        }
        throw new IllegalStateException("No ACTIVE RSA signing key available in TianquanJwtIssuerService");
    }

    private void reloadIfNeeded(boolean force) {
        long nowMs = System.currentTimeMillis();
        if (!force && (nowMs - lastFileCheckMillis) < 15_000L && !loadedKeys.isEmpty()) {
            return;
        }
        synchronized (this) {
            nowMs = System.currentTimeMillis();
            if (!force && (nowMs - lastFileCheckMillis) < 15_000L && !loadedKeys.isEmpty()) {
                return;
            }
            lastFileCheckMillis = nowMs;
            if (keysFile != null && Files.isReadable(keysFile)) {
                try {
                    long mtime = Files.getLastModifiedTime(keysFile).toMillis();
                    if (!force && mtime == lastModifiedMillis && !loadedKeys.isEmpty()) {
                        return;
                    }
                    List<SigningKeyEntry> parsed = parseKeysFile(keysFile);
                    this.loadedKeys = List.copyOf(parsed);
                    this.lastModifiedMillis = mtime;
                    log.info("Loaded {} RSA signing key(s) from {}", parsed.size(), keysFile);
                    return;
                } catch (Exception ex) {
                    if (!loadedKeys.isEmpty()) {
                        log.error("Failed to reload JWT signing keys from {} (retaining existing keys): {}", keysFile, ex.getMessage());
                        return;
                    }
                    throw new IllegalStateException("Failed to load JWT signing keys from " + keysFile, ex);
                }
            }
            if (!loadedKeys.isEmpty()) {
                return;
            }
            if (!ephemeralFallback) {
                throw new IllegalStateException("Required JWT signing keys file is missing or unreadable: " + keysFile);
            }
            SigningKeyEntry ephemeral = generateEphemeralKey();
            this.loadedKeys = List.of(ephemeral);
            log.info("Initialized ephemeral RSA-2048 JWT signing key kid={} (local/test mode)", ephemeral.kid());
        }
    }

    private List<SigningKeyEntry> parseKeysFile(Path file) throws Exception {
        String raw = Files.readString(file, StandardCharsets.UTF_8);
        JsonNode root = objectMapper.readTree(raw);
        JsonNode arr = root.isArray() ? root : root.path("keys");
        if (!arr.isArray() || arr.isEmpty()) {
            throw new IllegalArgumentException("keys.json must contain a non-empty 'keys' array");
        }
        KeyFactory kf = KeyFactory.getInstance("RSA");
        List<SigningKeyEntry> entries = new ArrayList<>();
        boolean hasActive = false;
        for (JsonNode node : arr) {
            String kid = node.path("kid").asText("").trim();
            String status = node.path("status").asText("ACTIVE").trim().toUpperCase();
            if (kid.isEmpty() || "REVOKED".equals(status)) {
                continue;
            }
            String pem = node.path("privateKeyPem").asText("").trim();
            if (pem.isEmpty()) {
                throw new IllegalArgumentException("Signing key " + kid + " missing privateKeyPem");
            }
            byte[] pkcs8 = decodePem(pem);
            RSAPrivateKey priv = (RSAPrivateKey) kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            if (!(priv instanceof RSAPrivateCrtKey crt)) {
                throw new IllegalArgumentException("Signing key " + kid + " must be a PKCS#8 CRT RSA private key");
            }
            RSAPublicKey pub = (RSAPublicKey) kf.generatePublic(
                    new RSAPublicKeySpec(crt.getModulus(), crt.getPublicExponent())
            );
            String createdStr = node.path("createdAt").asText("");
            Instant createdAt = createdStr.isBlank() ? clock.instant() : Instant.parse(createdStr);
            if ("ACTIVE".equals(status)) {
                hasActive = true;
            }
            entries.add(new SigningKeyEntry(
                    kid, status, priv, pub, JwksKeyGenerator.toPublicJwk(kid, pub), createdAt, "k8s-secret"
            ));
        }
        if (!hasActive) {
            throw new IllegalArgumentException("keys.json must contain at least one ACTIVE RSA signing key");
        }
        return entries;
    }

    private SigningKeyEntry generateEphemeralKey() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            KeyPair kp = gen.generateKeyPair();
            String kid = "tq-ephemeral-" + LocalDate.now().format(DateTimeFormatter.BASIC_ISO_DATE) + "-1";
            RSAPrivateKey priv = (RSAPrivateKey) kp.getPrivate();
            RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
            return new SigningKeyEntry(
                    kid, "ACTIVE", priv, pub, JwksKeyGenerator.toPublicJwk(kid, pub), clock.instant(), "ephemeral"
            );
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate ephemeral RSA-2048 keypair", ex);
        }
    }

    private static byte[] decodePem(String pem) {
        String stripped = pem
                .replaceAll("-----BEGIN [A-Z0-9 ]+-----", "")
                .replaceAll("-----END [A-Z0-9 ]+-----", "")
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(stripped);
    }
}

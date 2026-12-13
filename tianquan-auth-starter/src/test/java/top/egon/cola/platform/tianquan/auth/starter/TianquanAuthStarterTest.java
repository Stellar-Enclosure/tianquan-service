package top.egon.cola.platform.tianquan.auth.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TianquanAuthStarterTest {

    private static KeyPair generateRsa() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    private static String signUserJwt(
            RSAPrivateKey privateKey,
            String kid,
            String typ,
            String iss,
            String jti,
            long uid,
            long tid,
            String tcode,
            String sid,
            String ch,
            Instant iat,
            Instant exp
    ) throws Exception {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType(typ))
                .keyID(kid)
                .build();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(iss)
                .subject(String.valueOf(uid))
                .jwtID(jti)
                .issueTime(Date.from(iat))
                .expirationTime(Date.from(exp))
                .audience("stellar-web")
                .claim(TianquanJwtVerifier.CLAIM_SUB_TYPE, TianquanJwtVerifier.SUB_TYPE_USER)
                .claim("tid", tid)
                .claim("tcode", tcode)
                .claim("sid", sid)
                .claim("ch", ch)
                .claim("uname", "admin")
                .claim("sa", true)
                .claim("roles", List.of("SYSTEM_SUPER_ADMIN"))
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    private static String signClientJwt(
            RSAPrivateKey privateKey,
            String kid,
            String iss,
            String jti,
            String clientId,
            String aud,
            String scopes,
            Instant iat,
            Instant exp
    ) throws Exception {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .type(new JOSEObjectType(TianquanJwtVerifier.TYP_ACCESS))
                .keyID(kid)
                .build();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(iss)
                .subject(clientId)
                .jwtID(jti)
                .issueTime(Date.from(iat))
                .expirationTime(Date.from(exp))
                .audience(aud)
                .claim(TianquanJwtVerifier.CLAIM_SUB_TYPE, TianquanJwtVerifier.SUB_TYPE_CLIENT)
                .claim("client_id", clientId)
                .claim("scope", scopes)
                .build();
        SignedJWT jwt = new SignedJWT(header, claims);
        jwt.sign(new RSASSASigner(privateKey));
        return jwt.serialize();
    }

    @Test
    void verifiesDualJwtChannelOverwriteRotationGraceAndLogout() throws Exception {
        KeyPair kp = generateRsa();
        String kid = "tq-key-1";
        Instant t0 = Instant.parse("2026-12-13T14:00:00Z");

        TianquanAuthProperties props = new TianquanAuthProperties();
        props.setIssuer("https://tianquan.stellar.internal");
        props.setAudience("yuheng");

        InMemoryTianquanSessionStore store = new InMemoryTianquanSessionStore();
        TianquanJwtVerifier verifier = new TianquanJwtVerifier(
                props,
                store,
                () -> Map.of(kid, (RSAPublicKey) kp.getPublic()),
                Clock.fixed(t0, ZoneOffset.UTC)
        );

        // 1. Login on web + login on app -> both active independently
        store.saveSession(100L, 1L, "BROWSER", new TianquanSessionRecordVO(
                "sid-web-1", "at-web-1", null, 0L, "rt-web-1", null, 0L,
                t0.plusSeconds(900).toString(), t0.plusSeconds(604800).toString(),
                t0.toString(), "127.0.0.1", "Chrome", "control", "admin", true, 10L, 20L
        ), 604800L);
        store.saveSession(100L, 1L, "APP", new TianquanSessionRecordVO(
                "sid-app-1", "at-app-1", null, 0L, "rt-app-1", null, 0L,
                t0.plusSeconds(900).toString(), t0.plusSeconds(604800).toString(),
                t0.toString(), "127.0.0.1", "iOS", "control", "admin", true, 10L, 20L
        ), 604800L);

        String webAt1 = signUserJwt((RSAPrivateKey) kp.getPrivate(), kid, TianquanJwtVerifier.TYP_ACCESS,
                props.getIssuer(), "at-web-1", 1L, 100L, "control", "sid-web-1", "web", t0, t0.plusSeconds(900));
        String webRt1 = signUserJwt((RSAPrivateKey) kp.getPrivate(), kid, TianquanJwtVerifier.TYP_REFRESH,
                props.getIssuer(), "rt-web-1", 1L, 100L, "control", "sid-web-1", "web", t0, t0.plusSeconds(604800));
        String appAt1 = signUserJwt((RSAPrivateKey) kp.getPrivate(), kid, TianquanJwtVerifier.TYP_ACCESS,
                props.getIssuer(), "at-app-1", 1L, 100L, "control", "sid-app-1", "app", t0, t0.plusSeconds(900));

        assertTrue(verifier.isTianquanJwt(webAt1));
        TianquanVerifiedJwtVO verifiedWeb = verifier.verifyAccessToken(webAt1);
        assertEquals(TianquanVerifiedJwtVO.TokenKind.USER_ACCESS, verifiedWeb.kind());
        assertEquals(1L, verifiedWeb.userId());
        assertEquals(100L, verifiedWeb.tenantId());
        assertEquals("web", verifiedWeb.channel());

        // Refresh JWT cannot be used as Access JWT
        assertThrows(TianquanJwtVerificationException.class, () -> verifier.verifyAccessToken(webRt1));
        assertEquals(TianquanVerifiedJwtVO.TokenKind.USER_REFRESH, verifier.verifyRefreshTokenSignatureOnly(webRt1).kind());

        // 2. Second login on web overwrites web ("顶号"), app stays active!
        store.saveSession(100L, 1L, "web", new TianquanSessionRecordVO(
                "sid-web-2", "at-web-2", null, 0L, "rt-web-2", null, 0L,
                t0.plusSeconds(900).toString(), t0.plusSeconds(604800).toString(),
                t0.toString(), "127.0.0.2", "Safari", "control", "admin", true, 10L, 20L
        ), 604800L);
        assertThrows(TianquanJwtVerificationException.class, () -> verifier.verifyAccessToken(webAt1));
        assertEquals("app", verifier.verifyAccessToken(appAt1).channel());

        // 3. Rotate web session: new at-web-3 & rt-web-3, previous at-web-2 valid during 60s grace, concurrent refresh gets GRACE_HIT
        TianquanSessionStore.RotateResultVO rot = store.rotateSession(
                100L, 1L, "web", "rt-web-2", "at-web-3", "rt-web-3",
                t0.plusSeconds(910).toString(), t0.plusSeconds(604810).toString(),
                t0.getEpochSecond() + 10L, 604800L
        );
        assertEquals(TianquanSessionStore.RotateStatus.ROTATED, rot.status());
        assertTrue(store.isAccessTokenActive(100L, 1L, "web", "at-web-2", t0.getEpochSecond() + 30L));
        assertFalse(store.isAccessTokenActive(100L, 1L, "web", "at-web-2", t0.getEpochSecond() + 80L));

        TianquanSessionStore.RotateResultVO grace = store.rotateSession(
                100L, 1L, "web", "rt-web-2", "at-web-x", "rt-web-x",
                t0.plusSeconds(920).toString(), t0.plusSeconds(604820).toString(),
                t0.getEpochSecond() + 20L, 604800L
        );
        assertEquals(TianquanSessionStore.RotateStatus.GRACE_HIT, grace.status());
        assertEquals("at-web-3", grace.record().atJti());

        // Replay outside 30s grace revokes entire web channel session
        TianquanSessionStore.RotateResultVO replay = store.rotateSession(
                100L, 1L, "web", "rt-web-2", "at-web-y", "rt-web-y",
                t0.plusSeconds(990).toString(), t0.plusSeconds(604890).toString(),
                t0.getEpochSecond() + 60L, 604800L
        );
        assertEquals(TianquanSessionStore.RotateStatus.REPLAY_REVOKED, replay.status());
        assertFalse(store.isAccessTokenActive(100L, 1L, "web", "at-web-3", t0.getEpochSecond() + 60L));

        // 4. Logout app channel -> immediately revoked
        store.revokeChannel(100L, 1L, "app");
        assertThrows(TianquanJwtVerificationException.class, () -> verifier.verifyAccessToken(appAt1));

        // 5. Service client_credentials token verifies locally without Redis
        String svcJwt = signClientJwt((RSAPrivateKey) kp.getPrivate(), kid, props.getIssuer(),
                "svc-jti-1", "tianji-process", "yuheng", "gateway:read gateway:write", t0, t0.plusSeconds(1800));
        TianquanVerifiedJwtVO verifiedSvc = verifier.verifyAccessToken(svcJwt);
        assertEquals(TianquanVerifiedJwtVO.TokenKind.SERVICE_ACCESS, verifiedSvc.kind());
        assertEquals("tianji-process", verifiedSvc.clientId());
        assertEquals(Set.of("gateway:read", "gateway:write"), verifiedSvc.scopes());
    }

    @Test
    void cachesAndProactivelyRefreshesClientCredentialsToken() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth2/token", exchange -> {
            int n = calls.incrementAndGet();
            String body = "{\"access_token\":\"svc-jwt-" + n + "\",\"token_type\":\"Bearer\",\"expires_in\":100}";
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            TianquanAuthProperties props = new TianquanAuthProperties();
            props.setTokenUri("http://127.0.0.1:" + port + "/oauth2/token");
            props.getClient().setClientId("yuheng-admin");
            props.getClient().setClientSecret("sec-123");

            Instant[] nowRef = {Instant.parse("2026-12-13T14:00:00Z")};
            Clock mutableClock = new Clock() {
                @Override public ZoneOffset getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(java.time.ZoneId zone) { return this; }
                @Override public Instant instant() { return nowRef[0]; }
            };

            TianquanClientCredentialsClient client = new TianquanClientCredentialsClient(props, new ObjectMapper(), mutableClock);
            assertEquals("svc-jwt-1", client.getAccessToken("tianshu", List.of("config:read")));
            assertEquals("svc-jwt-1", client.getAccessToken("tianshu", List.of("config:read")));
            assertEquals(1, calls.get());

            // Advance past 80% of 100s (81s) -> proactively refreshes
            nowRef[0] = nowRef[0].plus(Duration.ofSeconds(85));
            Map<String, String> headers = client.buildOutboundHeaders("tianshu", List.of("config:read"), 100L, "control", 1L);
            assertEquals("Bearer svc-jwt-2", headers.get("Authorization"));
            assertEquals("100", headers.get(TianquanClientCredentialsClient.HEADER_TENANT_ID));
            assertEquals("control", headers.get(TianquanClientCredentialsClient.HEADER_TENANT_CODE));
            assertEquals("1", headers.get(TianquanClientCredentialsClient.HEADER_ACTING_USER_ID));
            assertEquals(2, calls.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void autoConfigurationSucceedsWhenMultipleNonPrimaryClocksAndObjectMappersExist() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(TianquanAuthAutoConfiguration.class))
                .withBean("knowledgeClock", Clock.class, Clock::systemUTC)
                .withBean("egonColaClock", Clock.class, Clock::systemUTC)
                .withBean("idpClock", Clock.class, Clock::systemUTC)
                .withBean("rbac3Clock", Clock.class, Clock::systemUTC)
                .withBean("primaryLikeMapperA", ObjectMapper.class, ObjectMapper::new)
                .withBean("secondaryMapperB", ObjectMapper.class, ObjectMapper::new)
                .run(ctx -> {
                    assertNotNull(ctx.getBean(TianquanSessionStore.class));
                    assertNotNull(ctx.getBean(TianquanJwtVerifier.class));
                    assertNotNull(ctx.getBean(TianquanClientCredentialsClient.class));
                });
    }
}

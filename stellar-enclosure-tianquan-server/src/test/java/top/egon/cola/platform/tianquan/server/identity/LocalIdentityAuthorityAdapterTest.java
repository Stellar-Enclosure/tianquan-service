package top.egon.cola.platform.tianquan.server.identity;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import top.egon.cola.platform.tianquan.shoubing.contract.OAuthSecurityVersionBO;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateResponse;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityStatePurpose;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class LocalIdentityAuthorityAdapterTest {

    @Test
    void verifiesJwtInProcessCachesStatusAndBuffersAuditAsynchronouslyWithZeroHttpCalls() throws Exception {
        Instant baseTime = Instant.parse("2026-12-06T12:00:00Z");
        AtomicReference<Instant> currentInstant = new AtomicReference<>(baseTime);
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return currentInstant.get();
            }
        };

        JwtDecoder localDecoder = token -> {
            if ("invalid-token".equals(token)) {
                throw new JwtException("bad signature");
            }
            return new Jwt(
                    token,
                    baseTime,
                    baseTime.plusSeconds(300),
                    Map.of("alg", "RS256"),
                    Map.of(
                            "iss", "https://tianquan.local",
                            "sub", "sub-101",
                            "jti", "jti-101",
                            "aud", List.of("urn:stellar:app:tianquan"),
                            "client_id", "console-web"
                    )
            );
        };

        AtomicInteger lookupCalls = new AtomicInteger();
        AtomicReference<LocalIdentityAuthorityAdapter.StatusDecision> currentStatus = new AtomicReference<>(
                LocalIdentityAuthorityAdapter.StatusDecision.active(
                        OAuthSecurityVersionBO.builder().realm(2L).client(3L).subject(4L).build()
                )
        );
        LocalIdentityAuthorityAdapter.LocalStatusLookup statusLookup = (issuer, subject, clientId, jti) -> {
            lookupCalls.incrementAndGet();
            return currentStatus.get();
        };

        List<TokenUsageAuditEvent> drainedEvents = new CopyOnWriteArrayList<>();
        CountDownLatch auditDrained = new CountDownLatch(1);

        try (LocalIdentityAuthorityAdapter adapter = new LocalIdentityAuthorityAdapter(
                localDecoder,
                statusLookup,
                event -> {
                    drainedEvents.add(event);
                    auditDrained.countDown();
                },
                Duration.ofSeconds(15),
                10_000,
                4096,
                mutableClock
        )) {
            // Resolver always returns the in-process adapter itself (zero HTTP / zero foreign-user-authority)
            assertThat(adapter.forIssuer(URI.create("https://tianquan.local"))).isSameAs(adapter);

            IdentitySecurityStateRequest request = IdentitySecurityStateRequest.builder()
                    .purpose(IdentityStatePurpose.ACCESS_VALIDATION)
                    .accessToken("valid-jwt")
                    .expectedResource(URI.create("urn:stellar:app:tianquan"))
                    .expectedClientId("console-web")
                    .build();

            // 1st resolve -> cache miss -> invokes local lookup
            IdentitySecurityStateResponse first = adapter.resolve(request);
            assertThat(first.isEligible()).isTrue();
            assertThat(first.getSubject()).isEqualTo("sub-101");
            assertThat(first.getSecurityVersion().getSubject()).isEqualTo(4L);
            assertThat(lookupCalls.get()).isEqualTo(1);

            // 2nd resolve within 15s TTL -> served from short-TTL local cache
            currentInstant.set(baseTime.plusSeconds(10));
            IdentitySecurityStateResponse second = adapter.resolve(request);
            assertThat(second.isEligible()).isTrue();
            assertThat(lookupCalls.get()).isEqualTo(1);
            assertThat(adapter.getCacheHitCount()).isEqualTo(1);

            // Advance past 15s TTL and revoke -> re-checks in-process lookup and denies
            currentStatus.set(LocalIdentityAuthorityAdapter.StatusDecision.revoked("USER_DISABLED"));
            currentInstant.set(baseTime.plusSeconds(20));
            IdentitySecurityStateResponse revoked = adapter.resolve(request);
            assertThat(revoked.isEligible()).isFalse();
            assertThat(revoked.getReasonCode()).isEqualTo("USER_DISABLED");
            assertThat(lookupCalls.get()).isEqualTo(2);

            // Invalid JWT denied locally without touching status lookup
            IdentitySecurityStateResponse invalid = adapter.resolve(IdentitySecurityStateRequest.builder()
                    .purpose(IdentityStatePurpose.ACCESS_VALIDATION)
                    .accessToken("invalid-token")
                    .expectedResource(URI.create("urn:stellar:app:tianquan"))
                    .expectedClientId("console-web")
                    .build());
            assertThat(invalid.isEligible()).isFalse();
            assertThat(invalid.getReasonCode()).isEqualTo("TOKEN_INVALID");
            assertThat(lookupCalls.get()).isEqualTo(2);

            // Async audit enqueue returns immediately and drains on background worker
            TokenUsageAuditEvent auditEvent = new TokenUsageAuditEvent(
                    "evt-local-1",
                    1,
                    URI.create("https://tianquan.local"),
                    "urn:stellar:app:tianquan",
                    "a".repeat(64),
                    "b".repeat(64),
                    "c".repeat(64),
                    "SUCCESS",
                    "OK",
                    baseTime,
                    "trace-1"
            );
            IdentityAuditReceipt receipt = adapter.appendAudit(auditEvent);
            assertThat(receipt.outcome()).isEqualTo("LOCAL_ASYNC_ACCEPTED");
            assertThat(receipt.eventId()).isEqualTo("evt-local-1");
            assertThat(adapter.getAsyncAuditAcceptedCount()).isEqualTo(1);

            assertThat(auditDrained.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(drainedEvents).containsExactly(auditEvent);
        }
    }
}

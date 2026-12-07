package top.egon.cola.platform.tianquan.server.identity;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import top.egon.cola.platform.tianquan.shoubing.contract.OAuthSecurityVersionBO;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateResponse;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClient;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * In-process {@link IdentityAuthorityClient} and {@link IdentityAuthorityClientResolver} for the
 * unified Tianquan server.
 *
 * <p>Performs local JWT verification, short-TTL cached revocation/status lookup, and non-blocking
 * async audit buffering with zero HTTP hops and zero {@code foreign-user-authority} indirection.</p>
 */
public class LocalIdentityAuthorityAdapter
        implements IdentityAuthorityClient, IdentityAuthorityClientResolver, AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(LocalIdentityAuthorityAdapter.class);
    private static final String LOCAL_CLIENT_ID = "tianquan-local";

    private final JwtDecoder jwtDecoder;
    private final LocalStatusLookup statusLookup;
    private final Consumer<TokenUsageAuditEvent> auditSink;
    private final Duration revocationCacheTtl;
    private final int revocationCacheMaxSize;
    private final Clock clock;

    private final ConcurrentHashMap<String, CachedStatus> statusCache = new ConcurrentHashMap<>();
    private final BlockingQueue<TokenUsageAuditEvent> auditQueue;
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final Thread auditWorker;

    private final AtomicLong localResolveCount = new AtomicLong();
    private final AtomicLong cacheHitCount = new AtomicLong();
    private final AtomicLong asyncAuditAcceptedCount = new AtomicLong();
    private final AtomicLong asyncAuditDroppedCount = new AtomicLong();

    public LocalIdentityAuthorityAdapter(
            JwtDecoder jwtDecoder,
            LocalStatusLookup statusLookup,
            Consumer<TokenUsageAuditEvent> auditSink,
            Duration revocationCacheTtl,
            int revocationCacheMaxSize,
            int auditQueueCapacity,
            Clock clock
    ) {
        this.jwtDecoder = Objects.requireNonNull(jwtDecoder, "jwtDecoder");
        this.statusLookup = Objects.requireNonNull(statusLookup, "statusLookup");
        this.auditSink = Objects.requireNonNull(auditSink, "auditSink");
        this.revocationCacheTtl = revocationCacheTtl == null || revocationCacheTtl.isNegative()
                ? Duration.ofSeconds(15)
                : revocationCacheTtl;
        this.revocationCacheMaxSize = Math.max(1, revocationCacheMaxSize);
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.auditQueue = new LinkedBlockingQueue<>(Math.max(1, auditQueueCapacity));
        this.auditWorker = Thread.ofVirtual()
                .name("tianquan-local-audit-worker")
                .start(this::drainAuditQueue);
    }

    @Override
    public IdentityAuthorityClient forIssuer(URI verifiedIssuer) {
        Objects.requireNonNull(verifiedIssuer, "verifiedIssuer");
        return this;
    }

    @Override
    public IdentitySecurityStateResponse resolve(IdentitySecurityStateRequest request) {
        Objects.requireNonNull(request, "request");
        localResolveCount.incrementAndGet();

        if (request.getAccessToken() == null || request.getAccessToken().isBlank()) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "TOKEN_MISSING");
        }

        Jwt jwt;
        try {
            jwt = jwtDecoder.decode(request.getAccessToken());
        } catch (JwtException ex) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "TOKEN_INVALID");
        }

        Instant now = clock.instant();
        Instant expiresAt = jwt.getExpiresAt();
        if (expiresAt != null && !expiresAt.isAfter(now)) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "TOKEN_EXPIRED");
        }

        String expectedResource = request.getExpectedResource() == null
                ? null
                : request.getExpectedResource().toString();
        List<String> audiences = jwt.getAudience();
        if (expectedResource != null && audiences != null && !audiences.isEmpty()
                && !audiences.contains(expectedResource)) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "AUDIENCE_MISMATCH");
        }

        String tokenClientId = firstNonBlank(jwt.getClaimAsString("client_id"), jwt.getClaimAsString("azp"));
        if (request.getExpectedClientId() != null && !request.getExpectedClientId().isBlank()
                && tokenClientId != null && !request.getExpectedClientId().equals(tokenClientId)) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "CLIENT_MISMATCH");
        }

        String issuer = jwt.getIssuer() != null ? jwt.getIssuer().toString() : "local";
        String subject = jwt.getSubject();
        if (subject == null || subject.isBlank()) {
            return IdentitySecurityStateResponse.denied(request.getPurpose(), "SUBJECT_MISSING");
        }
        String jti = firstNonBlank(jwt.getId(), "none");
        String effectiveClientId = firstNonBlank(tokenClientId, request.getExpectedClientId(), LOCAL_CLIENT_ID);

        StatusDecision decision = lookupStatusCached(issuer, subject, effectiveClientId, jti, now);
        if (!decision.active()) {
            return IdentitySecurityStateResponse.denied(
                    request.getPurpose(),
                    firstNonBlank(decision.reasonCode(), "TOKEN_REVOKED")
            );
        }

        Long expSeconds = expiresAt != null ? expiresAt.getEpochSecond() : null;
        return IdentitySecurityStateResponse.builder()
                .purpose(request.getPurpose())
                .eligible(true)
                .reasonCode(firstNonBlank(decision.reasonCode(), "OK"))
                .issuer(issuer)
                .resource(expectedResource)
                .clientId(effectiveClientId)
                .subject(subject)
                .authorizationId(jwt.getClaimAsString("auth_id"))
                .authenticationJti(jwt.getId())
                .authorizationExpiresAt(expSeconds)
                .authenticationExpiresAt(expSeconds)
                .securityVersion(decision.securityVersion())
                .build();
    }

    @Override
    public IdentityAuditReceipt appendAudit(TokenUsageAuditEvent event) {
        Objects.requireNonNull(event, "event");
        boolean accepted = auditQueue.offer(event);
        String outcome;
        if (accepted) {
            asyncAuditAcceptedCount.incrementAndGet();
            outcome = "LOCAL_ASYNC_ACCEPTED";
        } else {
            asyncAuditDroppedCount.incrementAndGet();
            outcome = "LOCAL_ASYNC_DROPPED";
        }
        return new IdentityAuditReceipt(
                "local-" + UUID.randomUUID(),
                event.eventId(),
                fingerprint(event),
                event.issuer().toString(),
                LOCAL_CLIENT_ID,
                event.resource(),
                outcome,
                clock.instant()
        );
    }

    public long getLocalResolveCount() {
        return localResolveCount.get();
    }

    public long getCacheHitCount() {
        return cacheHitCount.get();
    }

    public long getAsyncAuditAcceptedCount() {
        return asyncAuditAcceptedCount.get();
    }

    public long getAsyncAuditDroppedCount() {
        return asyncAuditDroppedCount.get();
    }

    public int getPendingAuditQueueSize() {
        return auditQueue.size();
    }

    public void evictStatusCache() {
        statusCache.clear();
    }

    @Override
    public void close() {
        running.set(false);
        auditWorker.interrupt();
    }

    private StatusDecision lookupStatusCached(
            String issuer,
            String subject,
            String clientId,
            String jti,
            Instant now
    ) {
        if (revocationCacheTtl.isZero()) {
            return Objects.requireNonNull(statusLookup.check(issuer, subject, clientId, jti), "statusDecision");
        }
        String cacheKey = issuer + "|" + subject + "|" + clientId + "|" + jti;
        CachedStatus cached = statusCache.get(cacheKey);
        if (cached != null && cached.expiresAt().isAfter(now)) {
            cacheHitCount.incrementAndGet();
            return cached.decision();
        }
        StatusDecision fresh = Objects.requireNonNull(
                statusLookup.check(issuer, subject, clientId, jti),
                "statusDecision"
        );
        if (statusCache.size() >= revocationCacheMaxSize) {
            statusCache.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
            if (statusCache.size() >= revocationCacheMaxSize) {
                statusCache.clear();
            }
        }
        statusCache.put(cacheKey, new CachedStatus(fresh, now.plus(revocationCacheTtl)));
        return fresh;
    }

    private void drainAuditQueue() {
        while (running.get() || !auditQueue.isEmpty()) {
            try {
                TokenUsageAuditEvent event = auditQueue.take();
                try {
                    auditSink.accept(event);
                } catch (RuntimeException ex) {
                    log.warn("Local async audit sink failed for eventId={}", event.eventId(), ex);
                }
            } catch (InterruptedException interrupted) {
                if (!running.get()) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private static String fingerprint(TokenUsageAuditEvent event) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            String payload = event.eventId() + "|" + event.issuer() + "|" + event.resource()
                    + "|" + event.result() + "|" + event.reasonCode() + "|" + event.occurredAt();
            return HexFormat.of().formatHex(digest.digest(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate.trim();
            }
        }
        return null;
    }

    private record CachedStatus(StatusDecision decision, Instant expiresAt) {
    }

    /**
     * In-process lookup strategy for user/session revocation status.
     */
    @FunctionalInterface
    public interface LocalStatusLookup {
        StatusDecision check(String issuer, String subject, String clientId, String jti);

        static LocalStatusLookup alwaysActive() {
            return (issuer, subject, clientId, jti) -> StatusDecision.active(
                    OAuthSecurityVersionBO.builder().realm(1L).client(1L).subject(1L).build()
            );
        }
    }

    /**
     * Result of an in-process identity status/revocation check.
     */
    public record StatusDecision(boolean active, String reasonCode, OAuthSecurityVersionBO securityVersion) {

        public static StatusDecision active(OAuthSecurityVersionBO securityVersion) {
            return new StatusDecision(true, "OK", securityVersion);
        }

        public static StatusDecision revoked(String reasonCode) {
            return new StatusDecision(false, reasonCode, null);
        }
    }
}

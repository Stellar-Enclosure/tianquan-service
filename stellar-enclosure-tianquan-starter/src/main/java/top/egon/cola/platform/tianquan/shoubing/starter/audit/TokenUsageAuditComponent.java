package top.egon.cola.platform.tianquan.shoubing.starter.audit;

import jakarta.validation.Valid;
import jakarta.validation.Validator;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.component.common.trace.TraceContext;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditFingerprint;
import top.egon.cola.platform.tianquan.shoubing.core.observability.IdpSecurityMetricsRecorder;
import top.egon.cola.platform.tianquan.shoubing.core.observability.SecurityMetricObservationBO;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

/** Delivers secret-free events and verifies the committed SQL receipt for every delivery. */
@Slf4j
@Validated
public class TokenUsageAuditComponent implements AutoCloseable {
    private static final long WARNING_INTERVAL_NANOS = TimeUnit.MINUTES.toNanos(1);
    private static final long SHUTDOWN_TIMEOUT_SECONDS = 5;

    private final IdentityAuthorityClientResolver authority;
    private final Clock clock;
    private final Validator validator;
    private final IdpSecurityMetricsRecorder metrics;
    private final ThreadPoolExecutor auditExecutor;
    private final AtomicBoolean metricFailureLogged = new AtomicBoolean();
    private final AtomicLong lastAsyncWarning = new AtomicLong(System.nanoTime() - WARNING_INTERVAL_NANOS);

    /** Standalone callers retain synchronous delivery. */
    @Autowired
    public TokenUsageAuditComponent(
            @Qualifier("identityAuthorityClientResolver") IdentityAuthorityClientResolver authority,
            @Qualifier("idpClock") Clock clock,
            @Qualifier("defaultValidator") Validator validator,
            @Qualifier("idpSecurityMetricsRecorder") IdpSecurityMetricsRecorder metrics) {
        this(authority, clock, validator, metrics, new OAuthUsageObservationProperties());
    }

    public TokenUsageAuditComponent(IdentityAuthorityClientResolver authority, Clock clock, Validator validator,
            IdpSecurityMetricsRecorder metrics, OAuthUsageObservationProperties usage) {
        this.authority = authority;
        this.clock = clock;
        this.validator = validator;
        this.metrics = metrics;
        var deliveryMode = Objects.requireNonNull(usage.getDeliveryMode(), "deliveryMode");
        this.auditExecutor = usage.isEnabled() && deliveryMode == OAuthUsageObservationProperties.DeliveryMode.ASYNC
                ? new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS, new ArrayBlockingQueue<>(usage.getAsyncQueueCapacity()),
                        Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false).name("idp-audit-delivery").factory(),
                        (task, executor) -> {
                            observeDrop();
                            warnAsync(executor.isShutdown() ? "SHUTDOWN" : "QUEUE_FULL");
                        })
                : null;
    }

    public IdentityAuditReceipt appendStrict(@Valid TokenUsageAuditEvent event) {
        return deliver(validate(event));
    }

    private IdentityAuditReceipt deliver(TokenUsageAuditEvent value) {
        IdentityAuditReceipt receipt;
        long started = System.nanoTime();
        try {
            var client = authority.forResource(value.issuer(), URI.create(value.resource()));
            receipt = client.appendAudit(value);
            if (receipt == null || receipt.receiptId() == null
                    || !UUID.fromString(receipt.receiptId()).toString().equals(receipt.receiptId())
                    || !value.eventId().equals(receipt.eventId()) || !fingerprint(value).equals(receipt.eventFingerprint())
                    || !client.delegatedAuditSourceIssuer().orElse(value.issuer()).toASCIIString().equals(receipt.sourceIssuer())
                    || receipt.sourceClientId() == null || receipt.sourceClientId().isBlank() || receipt.sourceClientId().length() > 200
                    || !value.resource().equals(receipt.resource()) || !"STORED".equals(receipt.outcome())
                    || receipt.confirmedAt() == null || receipt.confirmedAt().isAfter(clock.instant().plusSeconds(60))) {
                throw new IllegalStateException("IDENTITY_AUDIT_RECEIPT_INVALID");
            }
        } catch (RuntimeException failure) {
            observeMetric(SecurityMetricObservationBO.builder().signal("oauth.audit.delivery").result("FAILED").build());
            observeMetric(SecurityMetricObservationBO.builder().signal("oauth.audit.delivery.duration").result("FAILED")
                    .duration(Duration.ofNanos(Math.max(0, System.nanoTime() - started))).build());
            throw new IllegalStateException("OAUTH_AUDIT_DELIVERY_UNAVAILABLE", failure);
        }
        observeMetric(SecurityMetricObservationBO.builder().signal("oauth.audit.delivery").result("CONFIRMED").build());
        observeMetric(SecurityMetricObservationBO.builder().signal("oauth.audit.delivery.duration").result("CONFIRMED")
                .duration(Duration.ofNanos(Math.max(0, System.nanoTime() - started))).build());
        Duration age = Duration.between(receipt.confirmedAt(), clock.instant());
        observeMetric(SecurityMetricObservationBO.builder().signal("receipt.age").result("CONFIRMED")
                .duration(age.isNegative() ? Duration.ZERO : age).build());
        return receipt;
    }

    /** Explicit receipt callers always wait for durable confirmation. */
    public IdentityAuditReceipt append(@Valid TokenUsageAuditEvent event) {
        return appendStrict(event);
    }

    public boolean isAsync() {
        return auditExecutor != null;
    }

    /** Observed verification uses the configured delivery mode. */
    public void appendObserved(@Valid TokenUsageAuditEvent event) {
        if (auditExecutor == null) {
            appendStrict(event);
            return;
        }
        var value = validate(event);
        var trace = captureTransportTrace();
        auditExecutor.execute(() -> {
            try {
                MDC.setContextMap(trace);
                deliver(value);
            } catch (RuntimeException failure) {
                Throwable cause = failure.getCause();
                warnAsync((cause == null ? failure : cause).getClass().getSimpleName());
            } finally {
                MDC.clear();
            }
        });
    }

    private static Map<String, String> captureTransportTrace() {
        // Retain only the bounded fields used by the authority HTTP client's trace propagation.
        var context = TraceContext.capture();
        Map<String, String> trace = new HashMap<>();
        putTraceField(trace, TraceContext.TRACE_ID, context.traceId());
        putTraceField(trace, TraceContext.SPAN_ID, context.spanId());
        putTraceField(trace, TraceContext.TRACE_FLAGS, context.traceFlags());
        putTraceField(trace, TraceContext.TRACESTATE, context.tracestate());
        putTraceField(trace, TraceContext.REQUEST_ID, context.requestId());
        return trace;
    }

    private static void putTraceField(Map<String, String> trace, String key, String value) {
        if (value != null) { trace.put(key, value); }
    }

    @Override
    public void close() {
        if (auditExecutor == null) { return; }
        auditExecutor.shutdown();
        try {
            if (auditExecutor.awaitTermination(SHUTDOWN_TIMEOUT_SECONDS, TimeUnit.SECONDS)) { return; }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
        var abandoned = auditExecutor.shutdownNow();
        abandoned.forEach(task -> observeDrop());
        warnAsync("SHUTDOWN_DRAIN_INCOMPLETE");
    }

    private TokenUsageAuditEvent validate(TokenUsageAuditEvent event) {
        return new ValidationUtils(validator).validate(Objects.requireNonNull(event, "event"));
    }

    private void observeDrop() {
        observeMetric(SecurityMetricObservationBO.builder().signal("oauth.audit.delivery").result("DEAD").build());
    }

    private void warnAsync(String reason) {
        long now = System.nanoTime();
        long previous = lastAsyncWarning.get();
        if (now - previous >= WARNING_INTERVAL_NANOS && lastAsyncWarning.compareAndSet(previous, now)) {
            log.warn("Asynchronous usage audit delivery incomplete, reason={}", reason);
        }
    }

    /** A domain-separated non-reversible reference; raw token material never enters the audit payload. */
    public String reference(@jakarta.validation.constraints.NotNull URI issuer,
            @jakarta.validation.constraints.NotBlank @jakarta.validation.constraints.Pattern(regexp = "[1-9][0-9]{0,18}") String tokenId) {
        if (issuer == null || !issuer.isAbsolute() || !"https".equalsIgnoreCase(issuer.getScheme())
                || issuer.getHost() == null || issuer.getUserInfo() != null || issuer.getQuery() != null || issuer.getFragment() != null
                || tokenId == null || !tokenId.matches("[1-9][0-9]{0,18}")) {
            throw new IllegalArgumentException("OAUTH_AUDIT_REFERENCE_INVALID");
        }
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
                    ("oauth-token-reference-v1\n" + issuer.toASCIIString() + "\n" + tokenId).getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("OAUTH_AUDIT_FINGERPRINT_UNAVAILABLE", unavailable);
        }
    }

    public String fingerprint(@Valid TokenUsageAuditEvent event) {
        return TokenUsageAuditFingerprint.of(new ValidationUtils(validator).validate(event));
    }

    private void observeMetric(SecurityMetricObservationBO sample) {
        if (metrics == IdpSecurityMetricsRecorder.NOOP) { return; }
        try { metrics.record(sample); }
        catch (RuntimeException failure) {
            if (metricFailureLogged.compareAndSet(false, true)) {
                log.warn("Audit observation unavailable; failureType={}", failure.getClass().getSimpleName());
            }
        }
    }
}

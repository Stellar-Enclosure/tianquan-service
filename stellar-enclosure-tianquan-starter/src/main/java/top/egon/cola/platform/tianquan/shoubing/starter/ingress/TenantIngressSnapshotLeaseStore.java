package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressSnapshotStateEnum.PREPARED;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressSnapshotStateEnum.REVOKED;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressSnapshotStateEnum.SERVING;

import com.fasterxml.jackson.databind.JsonNode;
import java.time.Duration;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressPreloadAckResult.EntryResult;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotKnownDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseEntryDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseResponseDTO;

/** Atomically replaces the entire lease view after validating material and continuity. */
public final class TenantIngressSnapshotLeaseStore {
    private static final Duration MAX_LEASE = Duration.ofSeconds(15);
    private static final int MAX_ENTRIES = 1000;
    private final TenantIngressMaterialCodec codec;
    private final LongSupplier nanoTime;
    private volatile ViewVO current = new ViewVO(Map.of(), Map.of(), Map.of(), Map.of(), 0L, 0L);

    public TenantIngressSnapshotLeaseStore(TenantIngressMaterialCodec codec, LongSupplier nanoTime) {
        this.codec = Objects.requireNonNull(codec);
        this.nanoTime = Objects.requireNonNull(nanoTime);
    }

    public List<TenantIngressSnapshotKnownDTO> known() {
        return summarize(current);
    }

    /** Current, verified material eligible for a later publisher preload acknowledgement. */
    public List<TenantIngressSnapshotKnownDTO> preloaded() {
        ViewVO view = current;
        return withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong())
                ? summarize(view) : List.of();
    }

    /** The first valid full batch can be empty before the first tenant is created. */
    boolean bootstrapReady() {
        ViewVO view = current;
        return withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong());
    }

    /** Finds an active snapshot whose human-origin auth issuer matches the exact issuer string. */
    public Optional<TenantIngressSnapshotVO> findActiveByHumanIssuer(String issuer) {
        if (issuer == null || issuer.isBlank()) {
            return Optional.empty();
        }
        ViewVO view = current;
        if (!withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong())) {
            return Optional.empty();
        }
        return view.entries().values().stream()
                .filter(lease -> lease.state() != REVOKED && lease.material() != null)
                .map(LeaseVO::material)
                .filter(snapshot -> issuer.equals(snapshot.humanIssuer().toASCIIString()))
                .findFirst();
    }

    Optional<PreloadViewVO> preloadView(List<TenantIngressSnapshotKnownDTO> known) {
        ViewVO view = current;
        if (!withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong())) {
            return Optional.empty();
        }
        var entries = known.stream().flatMap(item -> match(view, item).stream()).toList();
        long elapsed = nanoTime.getAsLong() - view.requestStarted();
        long remaining = elapsed >= 0 ? TimeUnit.NANOSECONDS.toMillis(view.lifetime() - elapsed) : 0;
        // A revoked tuple is an acknowledgement only if it appeared explicitly in this fresh batch.
        // If the view changes during observation, wait for the publisher to ask again.
        return current != view || remaining < 1 ? Optional.empty() : Optional.of(new PreloadViewVO(remaining, entries));
    }

    private static Optional<EntryResult> match(ViewVO view, TenantIngressSnapshotKnownDTO known) {
        var lease = view.entries().get(new KeyVO(known.host(), TenantIngressFormats.positiveLong(known.revision())));
        if (lease == null || lease.fence() != TenantIngressFormats.positiveLong(known.fence())
                || !lease.digest().equals(known.digest()) || lease.state() != REVOKED && lease.material() == null) {
            return Optional.empty();
        }
        return Optional.of(new EntryResult(known.host(), known.revision(), known.digest(), known.fence(), lease.state()));
    }

    private static List<TenantIngressSnapshotKnownDTO> summarize(ViewVO view) {
        return view.entries().entrySet().stream()
                .filter(entry -> entry.getValue().material() != null)
                .filter(entry -> entry.getValue().state() != REVOKED)
                .sorted(Comparator.comparing((Map.Entry<KeyVO, LeaseVO> entry) -> entry.getKey().host())
                        .thenComparingLong(entry -> entry.getKey().revision()))
                .map(entry -> new TenantIngressSnapshotKnownDTO(entry.getKey().host(),
                        Long.toString(entry.getKey().revision()), entry.getValue().digest(),
                        Long.toString(entry.getValue().fence())))
                .toList();
    }

    public synchronized boolean apply(long requestStartedNanos, TenantIngressSnapshotLeaseResponseDTO response) {
        Objects.requireNonNull(response);
        Duration duration = Duration.between(response.issuedAt(), response.expiresAt());
        if (duration.isZero() || duration.isNegative() || duration.compareTo(MAX_LEASE) > 0
                || response.entries() == null || response.entries().size() > MAX_ENTRIES) {
            throw invalidBatch();
        }
        long lifetime = duration.toNanos();
        ViewVO old = current;
        if (!withinLease(requestStartedNanos, lifetime, nanoTime.getAsLong())
                || old.lifetime() != 0 && requestStartedNanos - old.requestStarted() <= 0) {
            return false;
        }
        var newEntries = new HashMap<KeyVO, LeaseVO>();
        var tombstones = new HashMap<>(old.tombstones());
        var newHosts = new HashMap<>(old.hosts());
        var newAuthorities = new HashMap<>(old.authorities());
        var batchFences = new HashMap<String, Long>();
        for (TenantIngressSnapshotLeaseEntryDTO entry : response.entries()) {
            accept(entry, old, newEntries, newHosts, newAuthorities, batchFences);
            if (entry.state() == REVOKED) {
                var key = new KeyVO(entry.host(), TenantIngressFormats.positiveLong(entry.revision()));
                LeaseVO lease = newEntries.get(key);
                tombstones.put(key, new TombstoneVO(
                        new LeaseVO(lease.digest(), lease.fence(), REVOKED, null), requestStartedNanos));
            }
        }
        if (!withinLease(requestStartedNanos, lifetime, nanoTime.getAsLong())) {
            return false;
        }
        if (tombstones.size() > MAX_ENTRIES) {
            tombstones.entrySet().stream().sorted(Comparator.comparingLong(
                            entry -> entry.getValue().confirmedAt() - requestStartedNanos))
                    .limit(tombstones.size() - MAX_ENTRIES).map(Map.Entry::getKey).toList()
                    .forEach(tombstones::remove);
        }
        current = new ViewVO(Map.copyOf(newEntries), Map.copyOf(tombstones), Map.copyOf(newHosts),
                Map.copyOf(newAuthorities), requestStartedNanos, lifetime);
        return true;
    }

    private void accept(TenantIngressSnapshotLeaseEntryDTO entry, ViewVO old, Map<KeyVO, LeaseVO> newEntries,
            Map<String, HostHistoryVO> newHosts, Map<String, String> newAuthorities, Map<String, Long> batchFences) {
        if (entry == null || !TenantIngressFormats.appHost(entry.host()) || entry.state() == null) {
            throw invalidBatch();
        }
        long fence = TenantIngressFormats.positiveLong(entry.fence());
        long revision = TenantIngressFormats.positiveLong(entry.revision());
        TenantIngressFormats.requireDigest(entry.digest());
        Long priorInBatch = batchFences.putIfAbsent(entry.host(), fence);
        if (priorInBatch != null && priorInBatch != fence) {
            throw invalidBatch();
        }
        KeyVO key = new KeyVO(entry.host(), revision);
        LeaseVO prior = old.entries().get(key);
        if (prior == null && old.tombstones().containsKey(key)) {
            prior = old.tombstones().get(key).entry();
        }
        HostHistoryVO oldHost = old.hosts().get(entry.host());
        if (oldHost != null && (fence < oldHost.fence() || prior == null && revision <= oldHost.highestRevision())) {
            throw invalidBatch();
        }
        if (prior != null && (!prior.digest().equals(entry.digest())
                || prior.state() == REVOKED && entry.state() != REVOKED
                || prior.state() == SERVING && entry.state() == PREPARED
                || fence > prior.fence() && entry.state() != REVOKED)) {
            throw invalidBatch();
        }
        TenantIngressSnapshotVO material = resolveMaterial(entry, prior);
        HostHistoryVO host = newHosts.get(entry.host());
        String tenantId = host == null ? null : host.identityTenantId();
        if (material != null) {
            if (tenantId != null && !tenantId.equals(material.identityTenantId())) {
                throw invalidBatch();
            }
            tenantId = material.identityTenantId();
        }
        bindAuthority(newAuthorities, entry.host(), entry.host());
        bindAuthority(newAuthorities, "auth-" + entry.host(), entry.host());
        newHosts.put(entry.host(), new HostHistoryVO(fence, host == null ? revision
                : Math.max(revision, host.highestRevision()), tenantId));
        if (newEntries.putIfAbsent(key, new LeaseVO(entry.digest(), fence, entry.state(), material)) != null) {
            throw invalidBatch();
        }
    }

    private TenantIngressSnapshotVO resolveMaterial(TenantIngressSnapshotLeaseEntryDTO entry, LeaseVO prior) {
        JsonNode supplied = entry.material();
        if (supplied == null || supplied.isNull()) {
            if (prior == null || prior.material() == null) {
                if (entry.state() == REVOKED) {
                    return null;
                }
                throw invalidBatch();
            }
            return prior.material();
        }
        if (!codec.digest(supplied).equals(entry.digest())) {
            throw invalidBatch();
        }
        TenantIngressSnapshotVO material = codec.decode(supplied);
        if (!entry.host().equals(material.host()) || !entry.revision().equals(material.revision())) {
            throw invalidBatch();
        }
        return material;
    }

    private static void bindAuthority(Map<String, String> authorities, String authority, String host) {
        String prior = authorities.putIfAbsent(authority, host);
        if (prior != null && !prior.equals(host)) {
            throw invalidBatch();
        }
    }

    LookupVO lookup(String authority, long revision) {
        return lookup(authority, revision, false);
    }

    /** Caller must first authenticate an exact read-only probe on the trusted ingress connector. */
    LookupVO lookupForProbe(String authority, long revision) {
        return lookup(authority, revision, true);
    }

    private LookupVO lookup(String authority, long revision, boolean allowPrepared) {
        ViewVO view = current;
        String host = view.authorities().get(authority);
        boolean fresh = withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong());
        if (host == null) {
            return new LookupVO(null, null, fresh ? TenantIngressErrorEnum.NOT_FOUND
                    : TenantIngressErrorEnum.SNAPSHOT_UNAVAILABLE);
        }
        KeyVO key = new KeyVO(host, revision);
        LeaseVO lease = view.entries().get(key);
        if (lease != null && lease.state() == REVOKED || view.tombstones().containsKey(key)) {
            return new LookupVO(null, null, TenantIngressErrorEnum.NOT_FOUND);
        }
        if (!fresh || lease == null || !(lease.state() == SERVING || allowPrepared && lease.state() == PREPARED)) {
            return new LookupVO(null, null, TenantIngressErrorEnum.SNAPSHOT_UNAVAILABLE);
        }
        return new LookupVO(lease.material(), lease.digest(), null);
    }

    /** Kept separate from the existing application's readiness. */
    public boolean isReady() {
        ViewVO view = current;
        return withinLease(view.requestStarted(), view.lifetime(), nanoTime.getAsLong())
                && view.entries().values().stream().anyMatch(entry -> entry.state() == SERVING);
    }

    private static boolean withinLease(long requestStarted, long lifetime, long now) {
        long elapsed = now - requestStarted;
        return elapsed >= 0 && elapsed < lifetime;
    }

    private static IllegalArgumentException invalidBatch() {
        return new IllegalArgumentException("Invalid tenant ingress lease batch");
    }

    record LookupVO(TenantIngressSnapshotVO material, String digest, TenantIngressErrorEnum error) { }

    record PreloadViewVO(long remainingMillis, List<EntryResult> entries) {
        PreloadViewVO {
            entries = List.copyOf(entries);
        }
    }

    private record KeyVO(String host, long revision) { }

    private record LeaseVO(String digest, long fence, TenantIngressSnapshotStateEnum state,
            TenantIngressSnapshotVO material) { }

    private record TombstoneVO(LeaseVO entry, long confirmedAt) { }

    private record HostHistoryVO(long fence, long highestRevision, String identityTenantId) { }

    private record ViewVO(Map<KeyVO, LeaseVO> entries, Map<KeyVO, TombstoneVO> tombstones,
            Map<String, HostHistoryVO> hosts, Map<String, String> authorities, long requestStarted, long lifetime) { }
}

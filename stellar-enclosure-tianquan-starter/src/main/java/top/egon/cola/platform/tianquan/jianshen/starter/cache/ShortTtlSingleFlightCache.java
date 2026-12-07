package top.egon.cola.platform.tianquan.jianshen.starter.cache;

import java.time.InstantSource;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/** Bounded successful results with per-key in-flight sharing, including when the TTL is zero. */
public final class ShortTtlSingleFlightCache<K, V> {
    private final InstantSource clock;
    private final Duration ttl;
    private final int maxSize;
    private final Function<V, Instant> expiresAt;
    private final LinkedHashMap<K, Entry<V>> entries = new LinkedHashMap<>(16, 0.75f, true);
    private final ConcurrentHashMap<K, CompletableFuture<V>> inFlight = new ConcurrentHashMap<>();

    public ShortTtlSingleFlightCache(InstantSource clock, Duration ttl, int maxSize, Function<V, Instant> expiresAt) {
        this.clock = Objects.requireNonNull(clock, "clock");
        this.ttl = Objects.requireNonNull(ttl, "ttl");
        if (ttl.isNegative() || maxSize < 1) throw new IllegalArgumentException("cache TTL and maximum size are invalid");
        this.maxSize = maxSize;
        this.expiresAt = Objects.requireNonNull(expiresAt, "expiresAt");
    }

    public V get(K key, Instant principalExpiresAt, Supplier<V> loader) throws InterruptedException {
        CompletableFuture<V> pending;
        CompletableFuture<V> existing;
        synchronized (entries) {
            Entry<V> entry = entries.get(key);
            if (entry != null && entry.expiresAt().isAfter(clock.instant())) return entry.value();
            entries.remove(key);
            pending = new CompletableFuture<>();
            existing = inFlight.putIfAbsent(key, pending);
        }
        if (existing != null) return await(existing);
        try {
            V value = Objects.requireNonNull(loader.get(), "loaded value");
            synchronized (entries) {
                // An explicit invalidation also detaches the old flight from its key.
                if (!ttl.isZero() && inFlight.get(key) == pending) remember(key, value, principalExpiresAt);
            }
            pending.complete(value);
            return value;
        } catch (RuntimeException | Error failure) {
            pending.completeExceptionally(failure);
            throw failure;
        } finally {
            inFlight.remove(key, pending);
        }
    }

    /** Evicts matching entries, including results still loading at the time of invalidation. */
    public void invalidateIf(Predicate<? super K> matches) {
        synchronized (entries) {
            entries.keySet().removeIf(matches);
            inFlight.keySet().removeIf(matches);
        }
    }

    private V await(CompletableFuture<V> pending) throws InterruptedException {
        try {
            return pending.get();
        } catch (ExecutionException failure) {
            if (failure.getCause() instanceof RuntimeException runtime) throw runtime;
            if (failure.getCause() instanceof Error error) throw error;
            throw new IllegalStateException("snapshot load failed", failure.getCause());
        }
    }

    private void remember(K key, V value, Instant principalExpiresAt) {
        Instant now = clock.instant();
        Instant expiry = now.plus(ttl);
        Instant valueExpiry = expiresAt.apply(value);
        if (valueExpiry.isBefore(expiry)) expiry = valueExpiry;
        if (principalExpiresAt.isBefore(expiry)) expiry = principalExpiresAt;
        if (!expiry.isAfter(now)) return;
        entries.put(key, new Entry<>(value, expiry));
        if (entries.size() > maxSize) entries.pollFirstEntry();
    }

    private record Entry<V>(V value, Instant expiresAt) { }
}

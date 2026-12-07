package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.ToLongFunction;

/** Best-effort Redis versions for the local snapshot cache. SQL remains authoritative. */
@Slf4j
final class TenantPermissionVersionCoordinator implements AutoCloseable {
    static final Duration TIMEOUT = Duration.ofMillis(300);

    private final ToLongFunction<String> read;
    private final Consumer<String> increment;
    private final long timeoutNanos;
    private final ThreadPoolExecutor executor;
    // Read-side tenants come from the finite deployment bindings. Writes do not add entries.
    private final ConcurrentHashMap<String, Generation> generations = new ConcurrentHashMap<>();

    TenantPermissionVersionCoordinator(ToLongFunction<String> read, Consumer<String> increment, Duration timeout) {
        this.read = read;
        this.increment = increment;
        this.timeoutNanos = timeout.toNanos();
        // Bound blocked client work and fall back immediately when all workers are occupied.
        this.executor = read == null ? null : new ThreadPoolExecutor(0, 16, 30, TimeUnit.SECONDS,
                new SynchronousQueue<>(), Thread.ofPlatform().daemon().name("tenant-permission-redis-", 0).factory());
    }

    Generation current(String tenantId) {
        if (executor == null) return null;
        Long version = attempt(() -> read.applyAsLong(key(tenantId)));
        if (version == null) {
            return generations.computeIfAbsent(tenantId, ignored -> new Generation(null));
        }
        return generations.compute(tenantId, (ignored, previous) ->
                previous != null && version.equals(previous.redisVersion) ? previous : new Generation(version));
    }

    void increment(String tenantId) {
        if (executor == null) return;
        generations.computeIfPresent(tenantId, (ignored, previous) -> new Generation(previous.redisVersion));
        attempt(() -> {
            increment.accept(key(tenantId));
            return null;
        });
    }

    private <T> T attempt(Callable<T> operation) {
        long deadline = System.nanoTime() + timeoutNanos;
        try {
            var pending = executor.submit(operation);
            try {
                return pending.get(Math.max(0L, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } catch (InterruptedException interrupted) {
                pending.cancel(true);
                Thread.currentThread().interrupt();
            } catch (TimeoutException timeout) {
                pending.cancel(true);
                log.debug("Tenant permission version request timed out");
            } catch (ExecutionException failed) {
                log.debug("Tenant permission version request failed", failed.getCause());
            }
        } catch (RejectedExecutionException busy) {
            log.debug("Tenant permission version workers are unavailable");
        }
        return null;
    }

    private static String key(String tenantId) {
        return "tianquan:t:{" + tenantId + "}:perm_ver";
    }

    @Override
    public void close() {
        if (executor != null) executor.shutdownNow();
    }

    /** Identity changes on every observed version change, including a Redis reset. */
    static final class Generation {
        private final Long redisVersion;

        private Generation(Long redisVersion) {
            this.redisVersion = redisVersion;
        }
    }
}

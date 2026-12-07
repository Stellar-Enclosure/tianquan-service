package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import lombok.extern.slf4j.Slf4j;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseRequestDTO;

/** Keeps only one actual resolving task in flight, even when a source ignores interruption. */
@Slf4j
public final class TenantIngressSnapshotPoller implements AutoCloseable {
    static final Duration BUDGET = Duration.ofSeconds(3);
    private final ScheduledExecutorService timer;
    private final ThreadPoolExecutor worker;
    private final TenantIngressSnapshotLeaseSource source;
    private final TenantIngressSnapshotLeaseStore store;
    private final String instanceId;
    private final AtomicBoolean warned = new AtomicBoolean();

    public TenantIngressSnapshotPoller(TenantIngressSnapshotLeaseSource source, TenantIngressSnapshotLeaseStore store,
            String podId) {
        if (source != null && (podId == null || !podId.matches("[A-Za-z0-9._-]{1,128}"))) {
            throw new IllegalArgumentException("Tenant ingress instance-id must identify the receiver Pod");
        }
        this.source = source;
        this.store = store;
        this.instanceId = podId == null ? null : podId + ":" + UUID.randomUUID();
        this.timer = Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().name("tenant-ingress-poll").factory());
        this.worker = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.NANOSECONDS, new SynchronousQueue<>(),
                Thread.ofPlatform().daemon().name("tenant-ingress-feed").factory());
    }

    public String instanceId() {
        return instanceId;
    }

    public void start() {
        if (source != null) {
            timer.execute(this::poll);
        }
    }

    private void poll() {
        long started = System.nanoTime();
        try {
            var known = new TenantIngressSnapshotLeaseRequestDTO(instanceId, store.known());
            var pending = worker.submit(() -> source.resolve(known));
            try {
                long budget = BUDGET.toNanos() - (System.nanoTime() - started);
                var batch = pending.get(Math.max(0L, budget), TimeUnit.NANOSECONDS);
                if (System.nanoTime() - started < BUDGET.toNanos() && store.apply(started, batch)) {
                    warned.set(false);
                }
            } catch (TimeoutException timeout) {
                pending.cancel(true);
                failed();
            } catch (InterruptedException stopped) {
                pending.cancel(true);
                Thread.currentThread().interrupt();
            }
        } catch (ExecutionException | RuntimeException unavailable) {
            failed();
        } finally {
            if (!timer.isShutdown() && !Thread.currentThread().isInterrupted()) {
                long delay = ThreadLocalRandom.current().nextLong(4750L, 5251L)
                        - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
                try {
                    timer.schedule(this::poll, Math.max(0L, delay), TimeUnit.MILLISECONDS);
                } catch (RejectedExecutionException closed) {
                    // Shutdown won the race with the next poll.
                }
            }
        }
    }

    private void failed() {
        if (warned.compareAndSet(false, true)) {
            log.warn("Tenant ingress snapshot refresh failed. Existing leases retain their original expiration.");
        }
    }

    @Override
    public void close() {
        timer.shutdownNow();
        worker.shutdownNow();
    }
}

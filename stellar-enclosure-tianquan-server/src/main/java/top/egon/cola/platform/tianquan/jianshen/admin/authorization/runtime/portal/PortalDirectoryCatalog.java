package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryFactsRepository.Candidate;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.business.repository.DdcCatalogGateway;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.tenant.domain.CatalogProjectionTenantContext;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.tenant.domain.TenantContext;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

/** Confirms only locally eligible applications against the tenant's logical catalog. */
@Component
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.portal-directory", name = "enabled", havingValue = "true")
public class PortalDirectoryCatalog {

    static final Duration DIRECTORY_TTL = Duration.ofSeconds(30);
    private static final Duration CACHE_TTL = Duration.ofSeconds(5);
    private static final Duration CONFIRMATION_TIMEOUT = Duration.ofSeconds(5);
    private static final int WORKERS = 4;
    private static final int QUEUE_CAPACITY = 64;
    private static final int CACHE_CAPACITY = 32;
    private static final int MAX_CACHEABLE_BINDINGS = 256;

    private final DdcCatalogGateway gateway;
    private final LongSupplier nanoTime;
    private final long timeoutNanos;
    private final ThreadPoolExecutor executor;
    private final Map<BusinessKey, CatalogEntry> cache = new LinkedHashMap<>(CACHE_CAPACITY, 0.75f, true);
    private final Map<String, Object> tenantEpochs = new LinkedHashMap<>(CACHE_CAPACITY, 0.75f, true);

    @Autowired
    public PortalDirectoryCatalog(DdcCatalogGateway gateway) {
        this(gateway, System::nanoTime, CONFIRMATION_TIMEOUT, WORKERS, QUEUE_CAPACITY);
    }

    PortalDirectoryCatalog(DdcCatalogGateway gateway, LongSupplier nanoTime, Duration timeout, int workers,
            int queueCapacity) {
        this.gateway = gateway;
        this.nanoTime = nanoTime;
        this.timeoutNanos = timeout.toNanos();
        this.executor = new ThreadPoolExecutor(workers, workers, 0L, TimeUnit.MILLISECONDS,
                new ArrayBlockingQueue<>(queueCapacity), Thread.ofPlatform().name("portal-catalog-", 0)
                        .daemon().inheritInheritableThreadLocals(false).factory());
    }

    Confirmation confirm(String tenantId, List<Candidate> candidates) {
        // Validate the caller's tenant before consulting the cache or moving work off-thread.
        var incoming = TenantContext.currentOrNull();
        if (incoming != null && !tenantId.equals(incoming.effectiveTenantId())) {
            throw new Rbac3RuleViolation("PERMISSION_DENIED");
        }
        return CatalogProjectionTenantContext.call(tenantId, () -> confirmForTenant(tenantId, candidates));
    }

    private Confirmation confirmForTenant(String tenantId, List<Candidate> candidates) {
        long deadline = nanoTime.getAsLong() + timeoutNanos;
        Object epoch = tenantEpoch(tenantId);
        Map<BusinessKey, CatalogEntry> entries = new LinkedHashMap<>();
        for (Candidate candidate : candidates) {
            if (candidate.ddcBusinessId() == null || candidate.ddcBusinessId().isBlank()) {
                // The gateway interprets a blank selector as an unfiltered list. An exact match is impossible.
                continue;
            }
            var key = new BusinessKey(tenantId, candidate.ddcBusinessId());
            if (!entries.containsKey(key)) {
                entries.put(key, cached(key));
            }
        }

        Map<BusinessKey, CatalogEntry> fetched = fetchMissing(entries, deadline, epoch);
        entries.putAll(fetched);
        long now = nanoTime.getAsLong();
        if (Thread.currentThread().isInterrupted() || deadline - now <= 0L) {
            throw unavailable();
        }
        // Cache admission lasts five seconds. A directory can use the same observation for up
        // to thirty seconds from the original read, including when that observation is reused.
        long oldestAgeNanos = 0L;
        for (CatalogEntry entry : entries.values()) {
            oldestAgeNanos = Math.max(oldestAgeNanos, now - entry.observedAtNanos());
        }
        Set<String> applications = new HashSet<>();
        for (Candidate candidate : candidates) {
            CatalogEntry entry = entries.get(new BusinessKey(tenantId, candidate.ddcBusinessId()));
            if (entry != null && entry.bindings().contains(new ApplicationBinding(candidate.ddcApplicationId(),
                    candidate.applicationCode()))) {
                applications.add(candidate.applicationCode());
            }
        }
        remember(tenantId, epoch, fetched);
        return new Confirmation(Set.copyOf(applications), now - oldestAgeNanos + DIRECTORY_TTL.toNanos(), nanoTime);
    }

    private Map<BusinessKey, CatalogEntry> fetchMissing(Map<BusinessKey, CatalogEntry> entries, long deadline,
            Object epoch) {
        var submitted = new ArrayList<FutureTask<Fetch>>();
        Map<BusinessKey, CatalogEntry> fetched = new LinkedHashMap<>();
        try {
            for (var entry : entries.entrySet()) {
                if (entry.getValue() == null) {
                    var task = new FutureTask<>(() -> load(entry.getKey(), deadline, epoch));
                    submitted.add(task);
                    executor.execute(task);
                }
            }
            // Reads run concurrently, but the first failing business in request order determines the error.
            for (var task : submitted) {
                Fetch result = task.get(Math.max(0L, deadline - nanoTime.getAsLong()), TimeUnit.NANOSECONDS);
                fetched.put(result.key(), result.entry());
            }
            return fetched;
        } catch (RejectedExecutionException | TimeoutException overloadedOrTimedOut) {
            throw unavailable();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (ExecutionException failed) {
            if (failed.getCause() instanceof Rbac3RuleViolation violation) {
                throw violation;
            }
            if (failed.getCause() instanceof Error error) {
                throw error;
            }
            throw unavailable();
        } finally {
            for (var task : submitted) {
                if (task.cancel(true)) {
                    executor.remove(task);
                }
            }
        }
    }

    private Fetch load(BusinessKey key, long deadline, Object epoch) {
        long started = nanoTime.getAsLong();
        if (deadline - started <= 0L) {
            throw unavailable();
        }
        var warmed = cached(key);
        if (warmed != null) {
            return new Fetch(key, warmed);
        }
        var rows = CatalogProjectionTenantContext.call(key.tenantId(), () -> {
            try {
                return gateway.listApplications(key.businessId(), null);
            } catch (Rbac3RuleViolation denied) {
                // Process explicit denial even if another business determines this request's response.
                if ("SERVICE_IDENTITY_DENIED".equals(denied.reasonCode())
                        || "PERMISSION_DENIED".equals(denied.reasonCode())) {
                    invalidateTenant(key.tenantId(), epoch);
                }
                throw denied;
            }
        });
        Set<ApplicationBinding> bindings = new HashSet<>();
        for (var row : rows) {
            if (row.applicationEnabled() && row.businessEnabled() && key.businessId().equals(row.ddcBusinessId())
                    && row.appCode().length() <= 128) {
                bindings.add(new ApplicationBinding(row.ddcApplicationId(), row.appCode()));
            }
        }
        return new Fetch(key, new CatalogEntry(Set.copyOf(bindings), started));
    }

    private synchronized CatalogEntry cached(BusinessKey key) {
        CatalogEntry entry = cache.get(key);
        if (entry != null && cacheExpired(entry, nanoTime.getAsLong())) {
            cache.remove(key);
            return null;
        }
        return entry;
    }

    private synchronized Object tenantEpoch(String tenantId) {
        Object epoch = tenantEpochs.computeIfAbsent(tenantId, key -> new Object());
        if (tenantEpochs.size() > CACHE_CAPACITY) {
            removeTenant(tenantEpochs.keySet().iterator().next());
        }
        return epoch;
    }

    private synchronized void invalidateTenant(String tenantId, Object epoch) {
        if (tenantEpochs.get(tenantId) == epoch) {
            removeTenant(tenantId);
        }
    }

    private void removeTenant(String tenantId) {
        tenantEpochs.remove(tenantId);
        cache.keySet().removeIf(key -> key.tenantId().equals(tenantId));
    }

    private synchronized void remember(String tenantId, Object epoch, Map<BusinessKey, CatalogEntry> fetched) {
        if (tenantEpochs.get(tenantId) != epoch) {
            throw unavailable();
        }
        long now = nanoTime.getAsLong();
        fetched.forEach((key, entry) -> {
            CatalogEntry current = cache.get(key);
            if (current != null && current.observedAtNanos() - entry.observedAtNanos() >= 0L) {
                return;
            }
            // A late older response must not replace a newer observation. Large lists are used only for this call.
            if (entry.bindings().size() > MAX_CACHEABLE_BINDINGS || cacheExpired(entry, now)) {
                cache.remove(key);
                return;
            }
            cache.put(key, entry);
            if (cache.size() > CACHE_CAPACITY) {
                cache.remove(cache.keySet().iterator().next());
            }
        });
    }

    private static boolean cacheExpired(CatalogEntry entry, long now) {
        return now - entry.observedAtNanos() >= CACHE_TTL.toNanos();
    }

    @PreDestroy
    void close() {
        executor.shutdownNow();
    }

    private static Rbac3RuleViolation unavailable() {
        return new Rbac3RuleViolation("DIRECTORY_RUNTIME_UNAVAILABLE");
    }

    record Confirmation(Set<String> applicationCodes, long expiresAtNanos, LongSupplier nanoTime) {
        Duration lifetimeRemaining() {
            return Duration.ofNanos(expiresAtNanos - nanoTime.getAsLong());
        }
    }

    private record BusinessKey(String tenantId, String businessId) { }

    private record ApplicationBinding(String applicationId, String applicationCode) { }

    private record CatalogEntry(Set<ApplicationBinding> bindings, long observedAtNanos) { }

    private record Fetch(BusinessKey key, CatalogEntry entry) { }
}

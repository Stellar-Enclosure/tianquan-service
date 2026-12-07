package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncPermission;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncRequest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncResult;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Performs idempotent permission catalog upserts without requiring artifact/manifest digests,
 * qualification IDs, or CAS revision tokens.
 */
@Service("catalogSyncService")
public class CatalogSyncService {

    private static final String DEFAULT_ACTOR = "catalog-sync";

    private final CatalogSyncRepository repository;
    private final DatabaseClock clock;

    public CatalogSyncService(CatalogSyncRepository repository, DatabaseClock clock) {
        this.repository = Objects.requireNonNull(repository, "repository");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    @Transactional
    public CatalogSyncResult sync(CatalogSyncRequest request, String actor) {
        if (request == null) {
            throw new IllegalArgumentException("request is required");
        }
        String effectiveActor = (actor == null || actor.isBlank()) ? DEFAULT_ACTOR : actor.trim();
        Map<String, CatalogSyncPermission> deduplicated = deduplicate(request);
        CatalogSyncRepository.TargetContext target = repository.resolveTarget(request.appCode(), request.tenantId());
        Instant now = clock.transactionNow();

        int inserted = 0;
        int updated = 0;
        for (CatalogSyncPermission permission : deduplicated.values()) {
            String desiredDescription = formatDescription(permission);
            CatalogSyncRepository.ExistingPermission existing = target.existingByCode().get(permission.code());
            if (existing == null) {
                repository.insert(target, permission, desiredDescription, effectiveActor, now);
                inserted++;
            } else if (!isTerminal(existing.state()) && hasChanged(existing, permission, desiredDescription)) {
                repository.update(target, existing, permission, desiredDescription, effectiveActor, now);
                updated++;
            }
        }
        return new CatalogSyncResult(request.appCode(), deduplicated.size(), inserted, updated);
    }

    private static Map<String, CatalogSyncPermission> deduplicate(CatalogSyncRequest request) {
        Map<String, CatalogSyncPermission> byCode = new LinkedHashMap<>();
        for (CatalogSyncPermission incoming : request.permissions()) {
            byCode.merge(incoming.code(), incoming, (existing, next) -> {
                String name = !existing.name().equals(existing.code()) ? existing.name() : next.name();
                String group = existing.group() != null ? existing.group() : next.group();
                String httpMethod = existing.httpMethod() != null ? existing.httpMethod() : next.httpMethod();
                String path = existing.path() != null ? existing.path() : next.path();
                return new CatalogSyncPermission(existing.code(), name, group, httpMethod, path);
            });
        }
        return byCode;
    }

    private static boolean hasChanged(CatalogSyncRepository.ExistingPermission existing,
                                      CatalogSyncPermission desired,
                                      String desiredDescription) {
        boolean sameDescription = Objects.equals(existing.description(), desiredDescription);
        boolean sameName = Objects.equals(existing.name(), desired.name())
                || Objects.equals(existing.name(), desiredDescription);
        return !(sameDescription && sameName);
    }

    private static boolean isTerminal(String state) {
        return "RETIRED".equalsIgnoreCase(state) || "ARCHIVED".equalsIgnoreCase(state);
    }

    static String formatDescription(CatalogSyncPermission permission) {
        StringBuilder builder = new StringBuilder(permission.name());
        if (permission.group() != null) {
            builder.append(" [group=").append(permission.group()).append(']');
        }
        if (permission.httpMethod() != null || permission.path() != null) {
            builder.append(" (");
            if (permission.httpMethod() != null) {
                builder.append(permission.httpMethod());
                if (permission.path() != null) {
                    builder.append(' ');
                }
            }
            if (permission.path() != null) {
                builder.append(permission.path());
            }
            builder.append(')');
        }
        return builder.toString();
    }
}

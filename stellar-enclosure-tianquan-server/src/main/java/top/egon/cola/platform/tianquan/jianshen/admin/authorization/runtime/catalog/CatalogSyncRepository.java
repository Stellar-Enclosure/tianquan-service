package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncPermission;

import java.time.Instant;
import java.util.Map;

/** Persistence adapter for idempotent startup permission catalog sync. */
public interface CatalogSyncRepository {

    record ExistingPermission(String id, String code, String name, String description, String state) { }

    record TargetContext(String appCode, String tenantId, Map<String, ExistingPermission> existingByCode, Object handle) {
        public TargetContext {
            existingByCode = existingByCode == null ? Map.of() : Map.copyOf(existingByCode);
        }
    }

    /** Resolves target storage context (catalog scope/producer or application) and loads existing permissions by code. */
    TargetContext resolveTarget(String appCode, String tenantId);

    void insert(TargetContext target, CatalogSyncPermission permission, String description, String actor, Instant now);

    void update(TargetContext target, ExistingPermission existing, CatalogSyncPermission permission,
                String description, String actor, Instant now);
}

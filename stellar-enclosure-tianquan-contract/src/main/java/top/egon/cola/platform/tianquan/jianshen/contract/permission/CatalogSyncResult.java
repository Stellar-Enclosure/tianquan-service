package top.egon.cola.platform.tianquan.jianshen.contract.permission;

/** Summary of an idempotent startup catalog sync operation. */
public record CatalogSyncResult(
        String appCode,
        int syncedCount,
        int insertedCount,
        int updatedCount) {

    public CatalogSyncResult {
        if (appCode == null || appCode.isBlank()) {
            throw new IllegalArgumentException("appCode is required");
        }
        appCode = appCode.trim();
        if (syncedCount < 0 || insertedCount < 0 || updatedCount < 0) {
            throw new IllegalArgumentException("sync counts must be nonnegative");
        }
    }
}

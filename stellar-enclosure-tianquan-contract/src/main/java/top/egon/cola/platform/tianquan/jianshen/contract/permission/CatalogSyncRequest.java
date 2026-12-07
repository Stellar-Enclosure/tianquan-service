package top.egon.cola.platform.tianquan.jianshen.contract.permission;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;

/** Idempotent startup catalog sync payload requiring no artifact/manifest digest or CAS revision. */
public record CatalogSyncRequest(
        @NotBlank @Size(max = 128) String appCode,
        @Size(max = 64) String tenantId,
        @NotNull @Size(max = 10_000) List<@NotNull @Valid CatalogSyncPermission> permissions) {

    private static final int MAX_PERMISSIONS = 10_000;

    public CatalogSyncRequest {
        if (appCode == null || appCode.isBlank()) {
            throw new IllegalArgumentException("appCode is required");
        }
        appCode = appCode.trim();
        if (appCode.length() > 128 || appCode.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("appCode is invalid");
        }
        if (tenantId == null || tenantId.isBlank()) {
            tenantId = null;
        } else {
            tenantId = tenantId.trim();
            if (tenantId.length() > 64 || tenantId.codePoints().anyMatch(Character::isISOControl)) {
                throw new IllegalArgumentException("tenantId is invalid");
            }
        }
        if (permissions == null) {
            throw new IllegalArgumentException("permissions is required");
        }
        if (permissions.size() > MAX_PERMISSIONS) {
            throw new IllegalArgumentException("permissions exceeds its limit");
        }
        for (CatalogSyncPermission permission : permissions) {
            if (permission == null) {
                throw new IllegalArgumentException("permissions must not contain null entries");
            }
        }
        permissions = List.copyOf(permissions);
    }
}

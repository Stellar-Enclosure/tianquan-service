package top.egon.cola.platform.tianquan.jianshen.contract.permission;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.Locale;

/** Minimal permission entry submitted during idempotent startup catalog sync. */
public record CatalogSyncPermission(
        @NotBlank @Size(max = 128) String code,
        @Size(max = 200) String name,
        @Size(max = 128) String group,
        @Size(max = 16) String httpMethod,
        @Size(max = 512) String path) {

    public CatalogSyncPermission {
        code = requireText(code, "code", 128);
        name = normalizeOptional(name, 200);
        if (name == null) {
            name = code;
        }
        group = normalizeOptional(group, 128);
        httpMethod = normalizeOptional(httpMethod, 16);
        if (httpMethod != null) {
            httpMethod = httpMethod.toUpperCase(Locale.ROOT);
        }
        path = normalizeOptional(path, 512);
    }

    private static String requireText(String value, String field, int maxLength) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }
        String trimmed = value.trim();
        if (trimmed.length() > maxLength || trimmed.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException(field + " is invalid");
        }
        return trimmed;
    }

    private static String normalizeOptional(String value, int maxLength) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String trimmed = value.trim();
        if (trimmed.length() > maxLength || trimmed.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("optional field exceeds limit or contains control characters");
        }
        return trimmed;
    }
}

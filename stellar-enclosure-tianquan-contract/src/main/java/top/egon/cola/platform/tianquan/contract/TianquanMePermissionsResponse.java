package top.egon.cola.platform.tianquan.contract;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Unified one-shot response contract for {@code GET /api/v1/tianquan/me/permissions}.
 *
 * @param tenantId      active tenant identifier
 * @param subject       verified identity subject ({@code sub})
 * @param userId        authorization user identifier
 * @param appCode       target application code
 * @param authVersion   monotonic user authorization version
 * @param policyVersion monotonic policy version
 * @param menus         visible navigation menu items for the caller
 * @param permCodes     sorted/deduplicated effective permission codes
 * @param dataScopes    compiled data scope descriptors keyed by permission code
 */
public record TianquanMePermissionsResponse(
        String tenantId,
        String subject,
        String userId,
        String appCode,
        long authVersion,
        long policyVersion,
        List<TianquanMenuItem> menus,
        List<String> permCodes,
        Map<String, Object> dataScopes
) {

    public TianquanMePermissionsResponse {
        tenantId = required(tenantId, "tenantId");
        subject = required(subject, "subject");
        userId = required(userId, "userId");
        appCode = required(appCode, "appCode");
        if (authVersion < 0L) {
            throw new IllegalArgumentException("authVersion must not be negative");
        }
        if (policyVersion < 0L) {
            throw new IllegalArgumentException("policyVersion must not be negative");
        }
        menus = menus == null
                ? List.of()
                : menus.stream()
                .map(item -> Objects.requireNonNull(item, "menus entry must not be null"))
                .toList();
        permCodes = permCodes == null
                ? List.of()
                : permCodes.stream()
                .map(code -> required(code, "permCodes"))
                .distinct()
                .sorted()
                .toList();
        if (dataScopes == null || dataScopes.isEmpty()) {
            dataScopes = Map.of();
        } else {
            Map<String, Object> copied = new LinkedHashMap<>();
            dataScopes.forEach((key, value) -> copied.put(required(key, "dataScopes key"), value));
            dataScopes = Collections.unmodifiableMap(copied);
        }
    }

    private static String required(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required");
        }
        return value.trim();
    }
}

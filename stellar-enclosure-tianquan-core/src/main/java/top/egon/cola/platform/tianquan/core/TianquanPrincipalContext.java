package top.egon.cola.platform.tianquan.core;

import top.egon.cola.platform.tianquan.jianshen.contract.authorization.DataScopeDecision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Lightweight unified principal context bridging {@link IdentityPrincipal} and {@link SystemAuthorizationSnapshot}.
 */
public record TianquanPrincipalContext(
        String tenantId,
        String subject,
        String userId,
        String appCode,
        long authVersion,
        long policyVersion,
        Set<String> permissions,
        Map<String, DataScopeDecision> dataScopes
) {

    public TianquanPrincipalContext {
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
        permissions = permissions == null ? Set.of() : Set.copyOf(permissions);
        dataScopes = dataScopes == null ? Map.of() : Map.copyOf(dataScopes);
    }

    /**
     * Bridges an identity principal and an authorization snapshot into one unified context.
     */
    public static TianquanPrincipalContext from(
            IdentityPrincipal identity,
            SystemAuthorizationSnapshot snapshot
    ) {
        Objects.requireNonNull(identity, "identity");
        Objects.requireNonNull(snapshot, "snapshot");
        if (!identity.tenantId().equals(snapshot.tenantId())
                || !identity.subject().equals(snapshot.identitySub())) {
            throw new IllegalArgumentException("Authorization snapshot is not bound to the verified identity");
        }
        return new TianquanPrincipalContext(
                identity.tenantId(),
                identity.subject(),
                snapshot.rbac3UserId(),
                snapshot.systemCode(),
                snapshot.authVersion(),
                snapshot.policyVersion(),
                snapshot.permissions(),
                snapshot.dataScopes()
        );
    }

    public boolean hasPermission(String permissionCode) {
        return permissionCode != null && permissions.contains(permissionCode);
    }

    private static String required(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required");
        }
        return value.trim();
    }
}

package top.egon.cola.platform.tianquan.auth.starter;

import java.time.Instant;
import java.util.List;
import java.util.Set;

/**
 * Verified claims extracted from a Tianquan RS256 JWT (either User Access, User Refresh, or Service Access).
 */
public record TianquanVerifiedJwtVO(
        TokenKind kind,
        String jti,
        String issuer,
        List<String> audience,
        Instant issuedAt,
        Instant expiresAt,
        Long userId,
        Long tenantId,
        String tenantCode,
        String sessionId,
        String channel,
        String username,
        boolean superAdmin,
        Long staffId,
        Long orgId,
        List<String> roles,
        String clientId,
        Set<String> scopes
) {
    public enum TokenKind {
        USER_ACCESS,
        USER_REFRESH,
        SERVICE_ACCESS
    }
}

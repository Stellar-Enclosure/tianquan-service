package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo;

import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.enums.IdentityProfileGenderEnum;

import java.time.Instant;

/** Internal directory projection. Its additional fields are never used by the legacy RPC. */
public record IdentityProfileDetailsVO(
        String subject,
        String username,
        String displayName,
        String status,
        int failedLoginCount,
        Instant lockedUntil,
        Instant lastLoginAt,
        long version,
        String mobile,
        String email,
        String avatarUrl,
        IdentityProfileGenderEnum gender
) {
}

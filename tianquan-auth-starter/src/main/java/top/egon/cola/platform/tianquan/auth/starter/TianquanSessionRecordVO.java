package top.egon.cola.platform.tianquan.auth.starter;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * Immutable session state stored in Redis Hash {@code tq:auth:sess:{tid}:{uid}} under field {@code <channel>}.
 * Stores only token JTIs and non-sensitive session metadata (never raw JWT strings or user secrets).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
public record TianquanSessionRecordVO(
        String sid,
        String atJti,
        String atJtiPrev,
        long atPrevExpEpochSec,
        String rtJti,
        String rtJtiPrev,
        long rtGraceUntilEpochSec,
        String atExp,
        String rtExp,
        String loginAt,
        String ip,
        String ua,
        String tenantCode,
        String username,
        boolean superAdmin,
        Long staffId,
        Long orgId
) {
}

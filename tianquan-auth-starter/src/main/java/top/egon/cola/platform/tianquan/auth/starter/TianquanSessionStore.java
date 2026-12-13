package top.egon.cola.platform.tianquan.auth.starter;

import java.util.Map;
import java.util.Optional;

/**
 * Contract for the user multi-channel session table {@code <userId, [<channel, sessionRecord>] >}
 * backed by Redis Hash {@code tq:auth:sess:{tid}:{uid}}.
 */
public interface TianquanSessionStore {

    enum RotateStatus {
        ROTATED,
        GRACE_HIT,
        NOT_FOUND,
        REPLAY_REVOKED
    }

    record RotateResultVO(RotateStatus status, TianquanSessionRecordVO record) {
    }

    void saveSession(long tenantId, long userId, String channel, TianquanSessionRecordVO record, long ttlSeconds);

    Optional<TianquanSessionRecordVO> findChannelSession(long tenantId, long userId, String channel);

    boolean isAccessTokenActive(long tenantId, long userId, String channel, String accessJti, long nowEpochSec);

    RotateResultVO rotateSession(
            long tenantId,
            long userId,
            String channel,
            String presentedRtJti,
            String newAtJti,
            String newRtJti,
            String newAtExp,
            String newRtExp,
            long nowEpochSec,
            long ttlSeconds
    );

    void revokeChannel(long tenantId, long userId, String channel);

    boolean revokeBySessionId(long tenantId, long userId, String sessionId);

    void revokeAllChannels(long tenantId, long userId);

    Map<String, TianquanSessionRecordVO> listChannels(long tenantId, long userId);
}

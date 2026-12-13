package top.egon.cola.platform.tianquan.auth.starter;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe in-memory implementation of {@link TianquanSessionStore} with identical
 * single-channel overwrite, rotation, grace-period, and replay-revocation semantics.
 * Used automatically in local unit tests when {@code tianquan.auth.redis.enabled=false}.
 */
public class InMemoryTianquanSessionStore implements TianquanSessionStore {

    private static final long IN_FLIGHT_ACCESS_GRACE_SEC = 60L;
    private static final long CONCURRENT_REFRESH_GRACE_SEC = 30L;

    private record StoredEntry(TianquanSessionRecordVO record, long expireAtEpochSec) {
    }

    private final ConcurrentHashMap<String, ConcurrentHashMap<String, StoredEntry>> store = new ConcurrentHashMap<>();

    private String key(long tenantId, long userId) {
        return tenantId + ":" + userId;
    }

    @Override
    public void saveSession(long tenantId, long userId, String channel, TianquanSessionRecordVO record, long ttlSeconds) {
        String k = key(tenantId, userId);
        String f = TianquanChannelNormalizer.normalize(channel);
        long exp = Instant.now().getEpochSecond() + Math.max(1L, ttlSeconds);
        store.computeIfAbsent(k, ignored -> new ConcurrentHashMap<>()).put(f, new StoredEntry(record, exp));
    }

    @Override
    public Optional<TianquanSessionRecordVO> findChannelSession(long tenantId, long userId, String channel) {
        return findChannelSessionAt(tenantId, userId, channel, Instant.now().getEpochSecond());
    }

    private Optional<TianquanSessionRecordVO> findChannelSessionAt(long tenantId, long userId, String channel, long nowSec) {
        ConcurrentHashMap<String, StoredEntry> map = store.get(key(tenantId, userId));
        if (map == null) {
            return Optional.empty();
        }
        String f = TianquanChannelNormalizer.normalize(channel);
        StoredEntry entry = map.get(f);
        if (entry == null) {
            return Optional.empty();
        }
        if (entry.expireAtEpochSec() <= nowSec) {
            map.remove(f, entry);
            return Optional.empty();
        }
        return Optional.of(entry.record());
    }

    @Override
    public boolean isAccessTokenActive(long tenantId, long userId, String channel, String accessJti, long nowEpochSec) {
        if (accessJti == null || accessJti.isBlank()) {
            return false;
        }
        Optional<TianquanSessionRecordVO> opt = findChannelSessionAt(tenantId, userId, channel, nowEpochSec);
        if (opt.isEmpty()) {
            return false;
        }
        TianquanSessionRecordVO rec = opt.get();
        if (accessJti.equals(rec.atJti())) {
            return true;
        }
        return rec.atJtiPrev() != null
                && accessJti.equals(rec.atJtiPrev())
                && nowEpochSec <= rec.atPrevExpEpochSec();
    }

    @Override
    public synchronized RotateResultVO rotateSession(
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
    ) {
        String k = key(tenantId, userId);
        String f = TianquanChannelNormalizer.normalize(channel);
        ConcurrentHashMap<String, StoredEntry> map = store.get(k);
        if (map == null) {
            return new RotateResultVO(RotateStatus.NOT_FOUND, null);
        }
        StoredEntry entry = map.get(f);
        if (entry == null || entry.expireAtEpochSec() <= nowEpochSec) {
            map.remove(f);
            return new RotateResultVO(RotateStatus.NOT_FOUND, null);
        }
        TianquanSessionRecordVO rec = entry.record();
        if (presentedRtJti != null && presentedRtJti.equals(rec.rtJti())) {
            TianquanSessionRecordVO updated = new TianquanSessionRecordVO(
                    rec.sid(),
                    newAtJti,
                    rec.atJti(),
                    nowEpochSec + IN_FLIGHT_ACCESS_GRACE_SEC,
                    newRtJti,
                    rec.rtJti(),
                    nowEpochSec + CONCURRENT_REFRESH_GRACE_SEC,
                    newAtExp,
                    newRtExp,
                    rec.loginAt(),
                    rec.ip(),
                    rec.ua(),
                    rec.tenantCode(),
                    rec.username(),
                    rec.superAdmin(),
                    rec.staffId(),
                    rec.orgId()
            );
            map.put(f, new StoredEntry(updated, nowEpochSec + Math.max(1L, ttlSeconds)));
            return new RotateResultVO(RotateStatus.ROTATED, updated);
        }
        if (presentedRtJti != null && presentedRtJti.equals(rec.rtJtiPrev()) && nowEpochSec <= rec.rtGraceUntilEpochSec()) {
            return new RotateResultVO(RotateStatus.GRACE_HIT, rec);
        }
        map.remove(f);
        return new RotateResultVO(RotateStatus.REPLAY_REVOKED, null);
    }

    @Override
    public void revokeChannel(long tenantId, long userId, String channel) {
        ConcurrentHashMap<String, StoredEntry> map = store.get(key(tenantId, userId));
        if (map != null) {
            map.remove(TianquanChannelNormalizer.normalize(channel));
        }
    }

    @Override
    public boolean revokeBySessionId(long tenantId, long userId, String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        ConcurrentHashMap<String, StoredEntry> map = store.get(key(tenantId, userId));
        if (map == null) {
            return false;
        }
        return map.entrySet().removeIf(e -> sessionId.equals(e.getValue().record().sid()));
    }

    @Override
    public void revokeAllChannels(long tenantId, long userId) {
        store.remove(key(tenantId, userId));
    }

    @Override
    public Map<String, TianquanSessionRecordVO> listChannels(long tenantId, long userId) {
        ConcurrentHashMap<String, StoredEntry> map = store.get(key(tenantId, userId));
        if (map == null) {
            return Map.of();
        }
        long now = Instant.now().getEpochSecond();
        Map<String, TianquanSessionRecordVO> out = new LinkedHashMap<>();
        for (Map.Entry<String, StoredEntry> e : map.entrySet()) {
            if (e.getValue().expireAtEpochSec() > now) {
                out.put(e.getKey(), e.getValue().record());
            }
        }
        return out;
    }
}

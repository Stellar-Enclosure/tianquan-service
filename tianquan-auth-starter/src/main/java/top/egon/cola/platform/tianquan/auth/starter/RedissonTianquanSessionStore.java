package top.egon.cola.platform.tianquan.auth.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.redisson.api.RMap;
import org.redisson.api.RScript;
import org.redisson.api.RedissonClient;
import org.redisson.client.codec.StringCodec;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Redis Hash implementation of {@link TianquanSessionStore}:
 * <ul>
 *   <li>Key: {@code tq:auth:sess:{tid}:{uid}}</li>
 *   <li>Field: normalized channel ({@code web}, {@code app}, {@code h5}, {@code mini})</li>
 *   <li>Value: JSON {@link TianquanSessionRecordVO}</li>
 *   <li>TTL: per-field {@code HEXPIRE key ttl FIELDS 1 field} (Redis 7.4+ / 8.x, with key-level fallback)</li>
 * </ul>
 */
@Slf4j
public class RedissonTianquanSessionStore implements TianquanSessionStore, AutoCloseable {

    private static final long IN_FLIGHT_ACCESS_GRACE_SEC = 60L;
    private static final long CONCURRENT_REFRESH_GRACE_SEC = 30L;

    private static final String SAVE_LUA = """
            redis.call('HSET', KEYS[1], ARGV[1], ARGV[2])
            local ok = pcall(redis.call, 'HEXPIRE', KEYS[1], tonumber(ARGV[3]), 'FIELDS', 1, ARGV[1])
            if not ok then
                redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
            end
            return 1
            """;

    private static final String ROTATE_LUA = """
            local raw = redis.call('HGET', KEYS[1], ARGV[1])
            if not raw then
                return {'NOT_FOUND', ''}
            end
            local rec = cjson.decode(raw)
            local presented = ARGV[2]
            local newAtJti = ARGV[3]
            local newRtJti = ARGV[4]
            local nowSec = tonumber(ARGV[5])
            local atPrevExp = tonumber(ARGV[6])
            local rtGraceUntil = tonumber(ARGV[7])
            local newAtExp = ARGV[8]
            local newRtExp = ARGV[9]
            local ttlSec = tonumber(ARGV[10])

            if rec.rtJti == presented then
                rec.atJtiPrev = rec.atJti
                rec.atPrevExpEpochSec = atPrevExp
                rec.rtJtiPrev = rec.rtJti
                rec.rtGraceUntilEpochSec = rtGraceUntil
                rec.atJti = newAtJti
                rec.rtJti = newRtJti
                rec.atExp = newAtExp
                rec.rtExp = newRtExp
                local updated = cjson.encode(rec)
                redis.call('HSET', KEYS[1], ARGV[1], updated)
                local ok = pcall(redis.call, 'HEXPIRE', KEYS[1], ttlSec, 'FIELDS', 1, ARGV[1])
                if not ok then
                    redis.call('EXPIRE', KEYS[1], ttlSec)
                end
                return {'ROTATED', updated}
            end

            if rec.rtJtiPrev ~= nil and rec.rtJtiPrev ~= cjson.null and rec.rtJtiPrev == presented then
                local graceUntil = tonumber(rec.rtGraceUntilEpochSec or 0)
                if nowSec <= graceUntil then
                    return {'GRACE_HIT', raw}
                end
            end

            redis.call('HDEL', KEYS[1], ARGV[1])
            return {'REPLAY_REVOKED', ''}
            """;

    private final RedissonClient redisson;
    private final ObjectMapper objectMapper;
    private final String keyPrefix;
    private final boolean ownsClient;

    public RedissonTianquanSessionStore(
            RedissonClient redisson,
            ObjectMapper objectMapper,
            String keyPrefix,
            boolean ownsClient
    ) {
        this.redisson = Objects.requireNonNull(redisson, "redisson");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.keyPrefix = (keyPrefix == null || keyPrefix.isBlank()) ? "tq:auth:sess" : keyPrefix.trim();
        this.ownsClient = ownsClient;
    }

    private String buildKey(long tenantId, long userId) {
        return keyPrefix + ":" + tenantId + ":" + userId;
    }

    @Override
    public void saveSession(long tenantId, long userId, String channel, TianquanSessionRecordVO record, long ttlSeconds) {
        String key = buildKey(tenantId, userId);
        String field = TianquanChannelNormalizer.normalize(channel);
        long effTtl = Math.max(1L, ttlSeconds);
        try {
            String json = objectMapper.writeValueAsString(record);
            redisson.getScript(StringCodec.INSTANCE).eval(
                    RScript.Mode.READ_WRITE,
                    SAVE_LUA,
                    RScript.ReturnType.LONG,
                    Collections.singletonList(key),
                    field,
                    json,
                    String.valueOf(effTtl)
            );
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to persist Tianquan session in Redis for key=" + key + " ch=" + field, ex);
        }
    }

    @Override
    public Optional<TianquanSessionRecordVO> findChannelSession(long tenantId, long userId, String channel) {
        String key = buildKey(tenantId, userId);
        String field = TianquanChannelNormalizer.normalize(channel);
        try {
            RMap<String, String> map = redisson.getMap(key, StringCodec.INSTANCE);
            String raw = map.get(field);
            if (raw == null || raw.isBlank()) {
                return Optional.empty();
            }
            return Optional.of(objectMapper.readValue(raw, TianquanSessionRecordVO.class));
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to read Tianquan session from Redis for key=" + key + " ch=" + field, ex);
        }
    }

    @Override
    public boolean isAccessTokenActive(long tenantId, long userId, String channel, String accessJti, long nowEpochSec) {
        if (accessJti == null || accessJti.isBlank()) {
            return false;
        }
        Optional<TianquanSessionRecordVO> opt = findChannelSession(tenantId, userId, channel);
        if (opt.isEmpty()) {
            return false;
        }
        TianquanSessionRecordVO rec = opt.get();
        if (rec.rtExp() != null && !rec.rtExp().isBlank()) {
            try {
                if (Instant.parse(rec.rtExp()).getEpochSecond() <= nowEpochSec) {
                    return false;
                }
            } catch (Exception ignored) {
                return false;
            }
        }
        if (accessJti.equals(rec.atJti())) {
            return true;
        }
        return rec.atJtiPrev() != null
                && accessJti.equals(rec.atJtiPrev())
                && nowEpochSec <= rec.atPrevExpEpochSec();
    }

    @Override
    public RotateResultVO rotateSession(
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
        String key = buildKey(tenantId, userId);
        String field = TianquanChannelNormalizer.normalize(channel);
        long effTtl = Math.max(1L, ttlSeconds);
        try {
            List<Object> res = redisson.getScript(StringCodec.INSTANCE).eval(
                    RScript.Mode.READ_WRITE,
                    ROTATE_LUA,
                    RScript.ReturnType.LIST,
                    Collections.singletonList(key),
                    field,
                    presentedRtJti,
                    newAtJti,
                    newRtJti,
                    String.valueOf(nowEpochSec),
                    String.valueOf(nowEpochSec + IN_FLIGHT_ACCESS_GRACE_SEC),
                    String.valueOf(nowEpochSec + CONCURRENT_REFRESH_GRACE_SEC),
                    newAtExp,
                    newRtExp,
                    String.valueOf(effTtl)
            );
            if (res == null || res.isEmpty()) {
                return new RotateResultVO(RotateStatus.NOT_FOUND, null);
            }
            RotateStatus status = RotateStatus.valueOf(String.valueOf(res.get(0)));
            String payload = res.size() > 1 && res.get(1) != null ? String.valueOf(res.get(1)) : "";
            TianquanSessionRecordVO record = payload.isBlank()
                    ? null
                    : objectMapper.readValue(payload, TianquanSessionRecordVO.class);
            return new RotateResultVO(status, record);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to rotate Tianquan session in Redis for key=" + key + " ch=" + field, ex);
        }
    }

    @Override
    public void revokeChannel(long tenantId, long userId, String channel) {
        String key = buildKey(tenantId, userId);
        String field = TianquanChannelNormalizer.normalize(channel);
        redisson.getMap(key, StringCodec.INSTANCE).fastRemove(field);
    }

    @Override
    public boolean revokeBySessionId(long tenantId, long userId, String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        String key = buildKey(tenantId, userId);
        RMap<String, String> map = redisson.getMap(key, StringCodec.INSTANCE);
        Map<String, String> all = map.readAllMap();
        boolean removed = false;
        for (Map.Entry<String, String> entry : all.entrySet()) {
            try {
                TianquanSessionRecordVO rec = objectMapper.readValue(entry.getValue(), TianquanSessionRecordVO.class);
                if (sessionId.equals(rec.sid())) {
                    map.fastRemove(entry.getKey());
                    removed = true;
                }
            } catch (Exception ex) {
                log.warn("Failed to parse session entry while revoking sid={} on key={}: {}", sessionId, key, ex.getMessage());
            }
        }
        return removed;
    }

    @Override
    public void revokeAllChannels(long tenantId, long userId) {
        String key = buildKey(tenantId, userId);
        redisson.getKeys().delete(key);
    }

    @Override
    public Map<String, TianquanSessionRecordVO> listChannels(long tenantId, long userId) {
        String key = buildKey(tenantId, userId);
        RMap<String, String> map = redisson.getMap(key, StringCodec.INSTANCE);
        Map<String, String> rawAll = map.readAllMap();
        Map<String, TianquanSessionRecordVO> out = new LinkedHashMap<>();
        long nowSec = Instant.now().getEpochSecond();
        for (Map.Entry<String, String> e : rawAll.entrySet()) {
            try {
                TianquanSessionRecordVO rec = objectMapper.readValue(e.getValue(), TianquanSessionRecordVO.class);
                if (rec.rtExp() != null && !rec.rtExp().isBlank() && Instant.parse(rec.rtExp()).getEpochSecond() <= nowSec) {
                    continue;
                }
                out.put(e.getKey(), rec);
            } catch (Exception ex) {
                log.warn("Skipping malformed Redis session field={} on key={}: {}", e.getKey(), key, ex.getMessage());
            }
        }
        return out;
    }

    @Override
    public void close() {
        if (ownsClient && !redisson.isShutdown()) {
            redisson.shutdown();
        }
    }
}

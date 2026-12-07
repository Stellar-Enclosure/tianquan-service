package top.egon.cola.platform.tianquan.jianshen.starter.cache;

import java.time.Clock;
import java.time.Duration;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient;

/**
 * Compatibility name for {@link AuthorizationSnapshotLoader}, including per-key request coalescing.
 * @deprecated use {@link AuthorizationSnapshotLoader} for new integrations.
 */
@Deprecated(since = "0.0.1", forRemoval = false)
public final class SingleFlightSnapshotLoader extends AuthorizationSnapshotLoader {
    public SingleFlightSnapshotLoader(Rbac3AuthorizationClient client, String systemCode, Clock clock) {
        super(client, systemCode, clock);
    }

    public SingleFlightSnapshotLoader(Rbac3AuthorizationClient client, String systemCode,
            Duration cacheTtl, int maxSize, Clock clock) {
        super(client, systemCode, cacheTtl, maxSize, clock);
    }

    /** Retains the legacy signature while keeping cached entries isolated by verified token identity. */
    public SingleFlightSnapshotLoader(AuthorizationSnapshotCache cache, Rbac3AuthorizationClient client,
            String systemCode, Duration cacheTtl, Clock clock) {
        super(client, systemCode, cacheTtl, 5000, clock);
    }
}

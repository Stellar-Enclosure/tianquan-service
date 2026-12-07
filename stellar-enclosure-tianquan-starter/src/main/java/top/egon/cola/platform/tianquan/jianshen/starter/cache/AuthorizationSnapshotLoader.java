package top.egon.cola.platform.tianquan.jianshen.starter.cache;

import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedUserTokenCarrier;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Objects;

/** Loads verified authorization views with bounded caching and per-token concurrent request sharing. */
public class AuthorizationSnapshotLoader {
    private final Rbac3AuthorizationClient client;
    private final String systemCode;
    private final Clock clock;
    private final ShortTtlSingleFlightCache<Key, SystemAuthorizationSnapshot> cache;

    public AuthorizationSnapshotLoader(Rbac3AuthorizationClient client, String systemCode, Clock clock) {
        this(client, systemCode, Duration.ZERO, 5000, clock);
    }

    public AuthorizationSnapshotLoader(Rbac3AuthorizationClient client, String systemCode,
            Duration cacheTtl, int maxSize, Clock clock) {
        this.client = Objects.requireNonNull(client, "client");
        if (systemCode == null || systemCode.isBlank()) throw new IllegalArgumentException("systemCode is required");
        this.systemCode = systemCode;
        this.clock = Objects.requireNonNull(clock, "clock");
        this.cache = new ShortTtlSingleFlightCache<>(clock, cacheTtl, maxSize, SystemAuthorizationSnapshot::expiresAt);
    }

    public SystemAuthorizationSnapshot load(IdentityPrincipal principal) {
        return load(principal, VerifiedUserTokenCarrier.currentOrNull());
    }

    public SystemAuthorizationSnapshot load(IdentityPrincipal principal, String userAccessToken) {
        return load(principal, userAccessToken, null);
    }

    /** Explicit fences compare the request snapshot against a new authority read. */
    public SystemAuthorizationSnapshot loadFresh(IdentityPrincipal principal) {
        Objects.requireNonNull(principal, "principal");
        String token = VerifiedUserTokenCarrier.currentOrNull();
        requireProof(token);
        return fetch(principal, token, true);
    }

    public SystemAuthorizationSnapshot loadCurrentPermission(IdentityPrincipal principal, String userAccessToken, Duration budget) {
        return load(principal, userAccessToken, Objects.requireNonNull(budget, "budget"));
    }

    private SystemAuthorizationSnapshot load(IdentityPrincipal principal, String userAccessToken, Duration budget) {
        Objects.requireNonNull(principal, "principal");
        requireProof(userAccessToken);
        try {
            // This opt-in transport owns an end-to-end deadline and must retain its caller's budget.
            var snapshot = budget == null ? cache.get(new Key(systemCode, principal, fingerprint(userAccessToken)),
                    principal.expiresAt(), () -> fetch(principal, userAccessToken, false))
                    : client.fetchCurrentPermission(systemCode, principal, userAccessToken, budget);
            return requireCurrent(principal, snapshot);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Rbac3AuthorizationClient.AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_FETCH_INTERRUPTED", interrupted);
        }
    }

    private SystemAuthorizationSnapshot fetch(IdentityPrincipal principal, String userAccessToken, boolean fresh) {
        try {
            var snapshot = fresh ? client.fetchFresh(systemCode, principal, userAccessToken)
                    : client.fetch(systemCode, principal, userAccessToken);
            return requireCurrent(principal, snapshot);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Rbac3AuthorizationClient.AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_FETCH_INTERRUPTED", interrupted);
        }
    }

    private static void requireProof(String token) {
        if (token == null || token.isBlank()) {
            throw new Rbac3AuthorizationClient.AuthorizationUnavailableException("TIANQUAN_JIANSHEN_USER_TOKEN_UNAVAILABLE");
        }
    }

    private static String fingerprint(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 is required", unavailable);
        }
    }

    // The principal carries tokenId and authentication context. The proof fingerprint also isolates
    // issuers and any version claims absent from this version of IdentityPrincipal.
    private record Key(String systemCode, IdentityPrincipal principal, String proofFingerprint) { }

    /** Rechecks an already verified snapshot at a later boundary of the same request. */
    public SystemAuthorizationSnapshot requireCurrent(IdentityPrincipal principal, SystemAuthorizationSnapshot snapshot) {
        if (snapshot == null || !systemCode.equals(snapshot.systemCode())
                || !principal.tenantId().equals(snapshot.tenantId()) || !principal.subject().equals(snapshot.identitySub())
                || snapshot.permissionSnapshot() == null || snapshot.policyBinding() == null
                || !snapshot.expiresAt().isAfter(clock.instant()) || snapshot.expiresAt().isAfter(principal.expiresAt())) {
            throw new Rbac3AuthorizationClient.AuthorizationDeniedException("TIANQUAN_JIANSHEN_AUTHORIZATION_BINDING_MISMATCH");
        }
        return snapshot;
    }
}

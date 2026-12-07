package top.egon.cola.platform.tianquan.shoubing.starter.security.impl;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityStatePurpose;
import top.egon.cola.platform.tianquan.shoubing.starter.security.OAuthRevocationReader;
import top.egon.cola.platform.tianquan.shoubing.starter.security.domain.VerifiedJwtBO;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

/** Queries the database owner for locally verified access proofs and optionally reuses recent valid decisions. */
public final class DatabaseOAuthRevocationReader implements OAuthRevocationReader {
    private final IdentityAuthorityClientResolver clients;
    private final URI resource;
    private final Clock clock;
    private final Duration cacheTtl;
    private final int maxCacheSize;
    private final LinkedHashMap<CacheKey, CacheEntry> cache = new LinkedHashMap<>(16, 0.75f, true);
    private final ConcurrentHashMap<CacheKey, CompletableFuture<Result>> inFlight = new ConcurrentHashMap<>();

    public DatabaseOAuthRevocationReader(IdentityAuthorityClientResolver clients, URI resource) {
        this(clients, resource, Clock.systemUTC(), Duration.ZERO, 1);
    }

    public DatabaseOAuthRevocationReader(IdentityAuthorityClientResolver clients, URI resource,
            Clock clock, Duration cacheTtl, int maxCacheSize) {
        this.clients = Objects.requireNonNull(clients, "clients");
        this.resource = Objects.requireNonNull(resource, "resource");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl");
        if (cacheTtl.isNegative() || maxCacheSize < 1) {
            throw new IllegalArgumentException("revocation-cache requires ttl >= 0 and max-size > 0");
        }
        this.maxCacheSize = maxCacheSize;
    }

    @Override
    public Result check(VerifiedJwtBO proof) {
        return checkForIngress(proof, resource);
    }

    @Override
    public Result checkForIngress(VerifiedJwtBO proof, URI expectedResource) {
        try {
            proof.validate();
            String clientId = proof.getJwt().getClaimAsString("client_id");
            if (cacheTtl.isZero() || !clock.instant().isBefore(proof.getExpiresAt())) {
                return readAuthority(proof, expectedResource, clientId);
            }
            var version = proof.getSecurityVersion();
            var key = new CacheKey(proof.getTrustedIssuer().issuer().toASCIIString(), expectedResource.toASCIIString(),
                    proof.getAuthorizationId(), proof.getSubject(), clientId, version.getRealm(), version.getClient(),
                    version.getSubject(), fingerprint(proof.getJwt().getTokenValue()));
            return checkCached(key, proof, expectedResource, clientId);
        } catch (RuntimeException unavailable) {
            return Result.unavailable("IDENTITY_AUTHORITY_UNAVAILABLE");
        }
    }

    private Result checkCached(CacheKey key, VerifiedJwtBO proof, URI expectedResource, String clientId) {
        Result cached = getCached(key);
        if (cached != null) {
            return cached;
        }

        var pending = new CompletableFuture<Result>();
        var existing = inFlight.putIfAbsent(key, pending);
        if (existing != null) {
            return existing.join();
        }

        try {
            // A previous lookup may have filled the cache before this caller became the leader.
            Result result = getCached(key);
            if (result == null) {
                Instant checkedAt = clock.instant();
                result = readAuthority(proof, expectedResource, clientId);
                if (result.status() == Status.VALID) {
                    cacheValid(key, result, checkedAt, proof.getExpiresAt());
                }
            }
            pending.complete(result);
            return result;
        } catch (RuntimeException | Error failure) {
            pending.completeExceptionally(failure);
            throw failure;
        } finally {
            inFlight.remove(key, pending);
        }
    }

    private Result readAuthority(VerifiedJwtBO proof, URI expectedResource, String clientId) {
        URI issuer = proof.getTrustedIssuer().issuer();
        var request = IdentitySecurityStateRequest.builder().purpose(IdentityStatePurpose.ACCESS_VALIDATION)
                .accessToken(proof.getJwt().getTokenValue()).expectedResource(expectedResource)
                .expectedClientId(clientId).build();
        var state = clients.forResource(issuer, expectedResource).resolve(request);
        if (state == null || state.getPurpose() != IdentityStatePurpose.ACCESS_VALIDATION
                || state.getReasonCode() == null || !state.getReasonCode().matches("[A-Z0-9_]{1,96}")) {
            return Result.unavailable("IDENTITY_AUTHORITY_RESPONSE_INVALID");
        }
        if (!state.isEligible()) {
            return Result.revoked(state.getReasonCode());
        }
        if (!Objects.equals(state.getIssuer(), issuer.toASCIIString())
                || !Objects.equals(state.getSubject(), proof.getSubject())
                || state.getAuthorizationExpiresAt() == null
                || state.getAuthorizationExpiresAt() < proof.getExpiresAt().getEpochSecond()
                || !Objects.equals(state.getAuthorizationId(), proof.getAuthorizationId())
                || !Objects.equals(state.getClientId(), clientId)
                || !Objects.equals(state.getResource(), expectedResource.toASCIIString())
                || !Objects.equals(state.getSecurityVersion(), proof.getSecurityVersion())) {
            return Result.unavailable("IDENTITY_AUTHORITY_RESPONSE_INVALID");
        }
        return Result.valid();
    }

    private synchronized Result getCached(CacheKey key) {
        CacheEntry entry = cache.get(key);
        if (entry == null) {
            return null;
        }
        if (!clock.instant().isBefore(entry.expiresAt())) {
            cache.remove(key);
            return null;
        }
        return entry.result();
    }

    private synchronized void cacheValid(CacheKey key, Result result, Instant checkedAt, Instant proofExpiresAt) {
        Instant expiresAt = cacheTtl.compareTo(Duration.between(checkedAt, proofExpiresAt)) < 0
                ? checkedAt.plus(cacheTtl) : proofExpiresAt;
        if (clock.instant().isBefore(expiresAt)) {
            cache.put(key, new CacheEntry(result, expiresAt));
            if (cache.size() > maxCacheSize) {
                cache.pollFirstEntry();
            }
        }
    }

    private static String fingerprint(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 is unavailable", failure);
        }
    }

    private record CacheKey(String issuer, String expectedResource, String authorizationId, String subject,
            String clientId, long realmVersion, long clientVersion, Long subjectVersion, String tokenHash) {}

    private record CacheEntry(Result result, Instant expiresAt) {}
}

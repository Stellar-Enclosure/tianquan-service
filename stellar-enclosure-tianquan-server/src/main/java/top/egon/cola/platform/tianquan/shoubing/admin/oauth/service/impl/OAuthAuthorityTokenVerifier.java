package top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.net.URI;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.TenantIssuerService;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.enums.OAuthKeyStatusEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSigningKeyChanged;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSigningKeyRepository;

/** Local signature verification for authority endpoints; it never calls the remote authority client. */
@Component("oauthAuthorityTokenVerifier")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class OAuthAuthorityTokenVerifier {

    private static final Duration SIGNING_KEY_CACHE_TTL = Duration.ofSeconds(30);
    private static final int SIGNING_KEY_CACHE_MAX_SIZE = 512;

    @Qualifier("tenantIssuerService") private final TenantIssuerService issuers;
    @Qualifier("oAuthSigningKeyRepository") private final OAuthSigningKeyRepository keys;
    @Qualifier("idpClock") private final Clock clock;
    private final LinkedHashMap<SigningKeyCacheKey, CachedSigningKey> signingKeyCache =
            new LinkedHashMap<>(16, 0.75f, true);
    private volatile long signingKeyCacheGeneration;

    public VerifiedAccess verify(String compact, URI expectedAudience, String expectedClientId, boolean refreshContext) {
        if (expectedAudience == null) { throw invalid("JWT_PROOF_REQUIRED"); }
        return verifySignature(compact, null, expectedAudience, expectedClientId, refreshContext);
    }

    /** Use the admitted issuer for the signing-key lookup. The caller checks the signed tuple against its snapshot. */
    VerifiedAccess verifyIngress(String compact, URI admittedIssuer) {
        return verifySignature(compact, Objects.requireNonNull(admittedIssuer, "admittedIssuer"), null, null, false);
    }

    private VerifiedAccess verifySignature(String compact, URI admittedIssuer, URI expectedAudience,
            String expectedClientId, boolean refreshContext) {
        if (compact == null || compact.isBlank() || compact.length() > 16_384) {
            throw invalid("JWT_PROOF_REQUIRED");
        }
        try {
            SignedJWT signed = SignedJWT.parse(compact);
            var header = signed.getHeader();
            if (!JWSAlgorithm.RS256.equals(header.getAlgorithm()) || header.getType() == null
                    || !"at+jwt".equals(header.getType().toString()) || header.getKeyID() == null
                    || !header.getKeyID().matches("[A-Za-z0-9_-]{1,128}")
                    || header.getJWKURL() != null || header.getX509CertURL() != null
                    || header.getCriticalParams() != null && !header.getCriticalParams().isEmpty()) {
                throw invalid("JWT_HEADER_INVALID");
            }
            JWTClaimsSet claims = signed.getJWTClaimsSet();
            URI claimedIssuer = URI.create(required(claims.getIssuer(), "iss"));
            long cacheGeneration = signingKeyCacheGeneration;
            TrustedRealmBO realm = admittedIssuer == null
                    ? issuers.resolveExactIssuer(claimedIssuer) : resolveHumanIssuer(admittedIssuer);
            var key = signatureKey(realm, header.getKeyID(), cacheGeneration);
            if (!canVerify(key.status(), key.verifyUntil(), clock.instant()) || !signed.verify(key.verifier())) {
                throw invalid("JWT_SIGNATURE_INVALID");
            }
            Instant issued = instant(claims.getIssueTime(), "iat");
            Instant before = instant(claims.getNotBeforeTime(), "nbf");
            Instant expires = instant(claims.getExpirationTime(), "exp");
            Instant now = clock.instant();
            if (!expires.isAfter(before) || before.isBefore(issued)
                    || issued.isAfter(now.plusSeconds(30)) || before.isAfter(now.plusSeconds(30))
                    || Duration.between(issued, expires).compareTo(Duration.ofSeconds(600)) > 0
                    || !refreshContext && !expires.isAfter(now.minusSeconds(30))) {
                throw invalid("JWT_TIME_INVALID");
            }
            if (expectedAudience != null && !List.of(expectedAudience.toASCIIString()).equals(claims.getAudience())
                    || claims.getClaim("token_use") != null) { throw invalid("JWT_AUDIENCE_OR_USE_INVALID"); }
            String principal = required(claims.getStringClaim("principal_type"), "principal_type");
            if (!List.of("USER", "SERVICE").contains(principal)
                    || (refreshContext || realm.isHumanIssuer()) && !"USER".equals(principal)) {
                throw invalid("JWT_PRINCIPAL_TYPE_INVALID");
            }
            String clientId = required(claims.getStringClaim("client_id"), "client_id");
            if (expectedClientId != null && !expectedClientId.equals(clientId)) { throw invalid("JWT_CLIENT_MISMATCH"); }
            String tenant = claims.getStringClaim("tenant_id");
            String scopeContext = claims.getStringClaim("scope_context");
            if (realm.getBusinessTenantId() == null
                    ? tenant != null || !"SERVICE".equals(principal) || !"PLATFORM".equals(scopeContext)
                    : !"TENANT".equals(scopeContext) || admittedIssuer == null && !realm.getBusinessTenantId().toString().equals(tenant)) {
                throw invalid("JWT_ISSUER_TENANT_MISMATCH");
            }
            if (admittedIssuer != null) { positive(tenant, "tenant_id"); }
            positive(claims.getStringClaim("authorization_id"), "authorization_id");
            positive(claims.getStringClaim("client_registration_id"), "client_registration_id");
            positive(claims.getJWTID(), "jti"); required(claims.getSubject(), "sub");
            if ("SERVICE".equals(principal) && !clientId.equals(claims.getSubject())) { throw invalid("JWT_SERVICE_SUBJECT_INVALID"); }
            return new VerifiedAccess(realm, claims, header.getKeyID());
        } catch (OAuth2AuthenticationException failure) { throw failure; }
        catch (ParseException | JOSEException | IllegalArgumentException failure) {
            throw invalid("JWT_PROOF_INVALID");
        }
    }

    private SigningKey signatureKey(TrustedRealmBO realm, String kid, long cacheGeneration)
            throws ParseException, JOSEException {
        realm.validateTrustedPartition();
        if (TransactionSynchronizationManager.isActualTransactionActive()
                && !TransactionSynchronizationManager.isCurrentTransactionReadOnly()) {
            // A writer must see its own changes and keep uncommitted key state out of the shared cache.
            return loadSigningKey(realm, kid);
        }

        var cacheKey = new SigningKeyCacheKey(realm.getIssuer().toASCIIString(), realm.getStoragePartitionId(),
                realm.getTrustVersion(), kid);
        Instant lookupStarted;
        synchronized (signingKeyCache) {
            lookupStarted = clock.instant();
            CachedSigningKey cached = signingKeyCache.get(cacheKey);
            if (cached != null) {
                if (cached.expiresAt().isAfter(lookupStarted)) {
                    return cached.signingKey();
                }
                signingKeyCache.remove(cacheKey);
            }
        }

        var loaded = loadSigningKey(realm, kid);
        Instant expiresAt = lookupStarted.plus(SIGNING_KEY_CACHE_TTL);
        synchronized (signingKeyCache) {
            // A lookup already in progress can observe a row from before a committed lifecycle change.
            if (signingKeyCacheGeneration == cacheGeneration && expiresAt.isAfter(clock.instant())) {
                signingKeyCache.put(cacheKey, new CachedSigningKey(loaded, expiresAt));
                if (signingKeyCache.size() > SIGNING_KEY_CACHE_MAX_SIZE) {
                    signingKeyCache.pollFirstEntry();
                }
            }
        }
        return loaded;
    }

    private SigningKey loadSigningKey(TrustedRealmBO realm, String kid) throws ParseException, JOSEException {
        var row = keys.findByKid(realm, kid).orElseThrow(() -> invalid("JWT_KEY_UNKNOWN"));
        var status = row.getStatus();
        var verifyUntil = row.getVerifyUntil();
        if (!canVerify(status, verifyUntil, clock.instant())) {
            throw invalid("JWT_SIGNATURE_INVALID");
        }
        var verifier = new RSASSAVerifier(RSAKey.parse(row.getPublicJwk().toString()).toRSAPublicKey());
        return new SigningKey(verifier, status, verifyUntil);
    }

    private static boolean canVerify(OAuthKeyStatusEnum status, Instant verifyUntil, Instant now) {
        return switch (status) {
            case ACTIVE, PUBLISHED -> true;
            case VERIFY_ONLY -> verifyUntil != null && verifyUntil.isAfter(now);
            case null, default -> false;
        };
    }

    @TransactionalEventListener
    void signingKeyChanged(OAuthSigningKeyChanged change) {
        invalidateSigningKey(change.storagePartitionId(), change.kid());
    }

    /** Evicts the key for all issuer aliases of its storage partition. */
    public void invalidateSigningKey(long storagePartitionId, String kid) {
        synchronized (signingKeyCache) {
            signingKeyCacheGeneration++;
            signingKeyCache.keySet().removeIf(key -> key.storagePartitionId() == storagePartitionId && key.kid().equals(kid));
        }
    }

    private record SigningKeyCacheKey(String issuer, long storagePartitionId, long trustVersion, String kid) { }

    private record SigningKey(RSASSAVerifier verifier, OAuthKeyStatusEnum status, Instant verifyUntil) { }

    private record CachedSigningKey(SigningKey signingKey, Instant expiresAt) { }

    public TrustedRealmBO resolveHumanIssuer(URI issuer) {
        var realm = issuers.resolveExactIssuer(issuer);
        if (!realm.isHumanIssuer() || !issuer.toASCIIString().equals(realm.getIssuer().toASCIIString())) {
            throw invalid("JWT_ISSUER_TENANT_MISMATCH");
        }
        return realm;
    }

    /** A previously verified, owner-stored execution proof survives normal rotation, but not compromise. */
    void requireRecordedKey(TrustedRealmBO realm, String keyId) {
        Objects.requireNonNull(realm, "realm").validateTrustedPartition();
        if (keyId == null || !keyId.matches("[A-Za-z0-9_-]{1,128}")) throw invalid("JWT_KEY_UNKNOWN");
        var key = keys.findByKid(realm, keyId).orElseThrow(() -> invalid("JWT_KEY_UNKNOWN"));
        if (!List.of(OAuthKeyStatusEnum.ACTIVE, OAuthKeyStatusEnum.VERIFY_ONLY, OAuthKeyStatusEnum.RETIRED)
                .contains(key.getStatus())) throw invalid("JWT_KEY_INVALID");
    }

    public record VerifiedAccess(TrustedRealmBO realm, JWTClaimsSet claims, String keyId) {
        public long authorizationId() { return positive(text("authorization_id"), "authorization_id"); }
        public long clientPk() { return positive(text("client_registration_id"), "client_registration_id"); }
        public String text(String claim) {
            try { return required(claims.getStringClaim(claim), claim); }
            catch (java.text.ParseException invalid) { throw invalid("JWT_CLAIM_INVALID"); }
        }
        @Override public String toString() { return "VerifiedAccess[issuer=" + realm.getIssuer() + ",keyId=" + keyId + "]"; }
    }

    private static Instant instant(java.util.Date value, String name) {
        if (value == null) { throw invalid("JWT_" + name.toUpperCase() + "_REQUIRED"); }
        return value.toInstant();
    }

    private static String required(String value, String name) {
        if (value == null || value.isBlank() || !value.equals(value.trim()) || value.length() > 2048) {
            throw invalid("JWT_" + name.toUpperCase() + "_INVALID");
        }
        return value;
    }

    private static long positive(String value, String name) {
        if (value == null || !value.matches("[1-9][0-9]{0,18}")) { throw invalid("JWT_" + name.toUpperCase() + "_INVALID"); }
        try { return Long.parseLong(value); }
        catch (NumberFormatException failure) { throw invalid("JWT_" + name.toUpperCase() + "_INVALID"); }
    }

    private static OAuth2AuthenticationException invalid(String code) {
        return new OAuth2AuthenticationException(new OAuth2Error("invalid_token", code, null));
    }
}

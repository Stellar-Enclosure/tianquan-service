package top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthRealmRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.bo.OAuthSigningKeyBO;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.enums.OAuthKeyStatusEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSigningKeyRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.token.service.impl.OAuthKeyCipherComponent;
import top.egon.cola.platform.tianquan.shoubing.admin.token.service.impl.OAuthSecurityProjectionComponent;

@Service("oauthRealmBootstrapService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Slf4j
public class OAuthRealmBootstrapService {
    @Qualifier("oAuthRealmRepository")
    private final OAuthRealmRepository realms;
    @Qualifier("oAuthSigningKeyRepository")
    private final OAuthSigningKeyRepository keys;
    private final OAuthKeyCipherComponent cipher;
    private final OAuthSecurityProjectionComponent security;
    @Qualifier("jacksonObjectMapper")
    private final ObjectMapper mapper;
    @Qualifier("idpClock")
    private final Clock clock;

    @Transactional
    public TrustedRealmBO ensureReady(TrustedRealmBO canonical) {
        canonical.validateTrustedPartition();
        if (canonical.isHumanIssuer()) throw new IllegalArgumentException("AUTHORITY_CANONICAL_REALM_REQUIRED");

        OAuthRealmBO realm = realms.findByRealmKeyForUpdate(canonical).orElseGet(() -> create(canonical));
        if (!"ACTIVE".equals(realm.getStatus()) || realm.getActiveKid() == null || realm.getTrustVersion() == null
                || !canonical.getIssuer().equals(realm.getIssuer())
                || !canonical.getRealmKey().equals(realm.getRealmKey())
                || canonical.getRealmType() != realm.getRealmType()
                || !canonical.getStoragePartitionId().equals(realm.getStoragePartitionId())
                || !java.util.Objects.equals(canonical.getBusinessTenantId(), realm.getBusinessTenantId())) {
            throw new IllegalStateException("AUTHORITY_REALM_CONFLICT");
        }
        TrustedRealmBO current = TrustedRealmBO.builder().issuer(canonical.getIssuer()).realmKey(canonical.getRealmKey())
                .realmType(canonical.getRealmType()).storagePartitionId(canonical.getStoragePartitionId())
                .businessTenantId(canonical.getBusinessTenantId()).trustVersion(realm.getTrustVersion()).build();
        if (keys.findByKid(current, realm.getActiveKid()).filter(key -> key.getStatus() == OAuthKeyStatusEnum.ACTIVE).isEmpty()) {
            throw new IllegalStateException("AUTHORITY_KEY_INVALID");
        }
        security.recover(current);
        if (!security.isIssuerReady(current)) throw new IllegalStateException("AUTHORITY_SECURITY_INVALID");
        return current;
    }

    private OAuthRealmBO create(TrustedRealmBO realm) {
        OAuthRealmBO inserted = realms.save(realm, OAuthRealmBO.builder().issuer(realm.getIssuer())
                .realmKey(realm.getRealmKey()).realmType(realm.getRealmType())
                .storagePartitionId(realm.getStoragePartitionId()).businessTenantId(realm.getBusinessTenantId())
                .status("INITIALIZING").trustVersion(0L).build(), 0L);
        OAuthSigningKeyBO key = signingKey(realm);
        keys.save(realm, key, 0L);
        return realms.save(realm, inserted.setVersion(1L).setStatus("ACTIVE").setActiveKid(key.getKid()), 0L);
    }

    private OAuthSigningKeyBO signingKey(TrustedRealmBO realm) {
        byte[] encoded = null;
        try {
            var generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(3072);
            var pair = generator.generateKeyPair();
            encoded = pair.getPrivate().getEncoded();
            String kid = UUID.randomUUID().toString();
            var publicKey = new RSAKey.Builder((RSAPublicKey) pair.getPublic()).keyID(kid)
                    .algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).build();
            String pem = "-----BEGIN PRIVATE KEY-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(encoded)
                    + "\n-----END PRIVATE KEY-----";
            Instant now = clock.instant();
            return OAuthSigningKeyBO.builder().kid(kid).algorithm("RS256")
                    .publicJwk(mapper.valueToTree(publicKey.toPublicJWK().toJSONObject()))
                    .privateKeyCiphertext(cipher.encryptPrivateKey(realm, kid, pem)).status(OAuthKeyStatusEnum.ACTIVE)
                    .publishedAt(now).activatedAt(now).build();
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("AUTHORITY_CRYPTOGRAPHY_UNAVAILABLE", failure);
        } finally {
            if (encoded != null) Arrays.fill(encoded, (byte) 0);
        }
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.net.URI;
import java.time.Clock;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.TenantIssuerService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityService;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSigningKeyRepository;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateResponse;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.enums.OAuthKeyStatusEnum;
import top.egon.cola.platform.tianquan.shoubing.starter.security.DynamicHumanIssuerTrustProvider;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClient;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

/**
 * In-process {@link IdentityAuthorityClientResolver} and {@link DynamicHumanIssuerTrustProvider}
 * for the unified Tianquan IAM server.
 * Routes both IdP self-verification and RBAC3 {@code PermissionRuntimeProofService} directly
 * to the local {@link OAuthAuthorityService} and signing-key store without HTTP hops or static per-tenant JWKS.
 */
@Configuration(value = "OAuthLocalAuthorityConfiguration", proxyBeanMethods = false)
public class OAuthLocalAuthorityConfiguration {
    private static final List<OAuthKeyStatusEnum> VERIFICATION_KEY_STATUSES = List.of(
            OAuthKeyStatusEnum.ACTIVE, OAuthKeyStatusEnum.VERIFY_ONLY);

    @Bean("identityAuthorityClientResolver")
    @Primary
    IdentityAuthorityClientResolver identityAuthorityClientResolver(@Qualifier("oauthAuthorityService") OAuthAuthorityService authority,
            @Qualifier("tenantIssuerService") TenantIssuerService issuers, @Qualifier("trustedIssuerRegistry") TrustedIssuerRegistry trust) {
        return issuer -> {
            if (!OAuthHumanIssuerBindingBO.isHumanOrigin(issuer)) {
                trust.findByIssuer(issuer.toASCIIString()).orElseThrow(() -> new IllegalArgumentException("IDENTITY_AUTHORITY_ISSUER_UNTRUSTED"));
            }
            var realm = issuers.resolveExactIssuer(issuer);
            return new IdentityAuthorityClient() {
                @Override public IdentitySecurityStateResponse resolve(IdentitySecurityStateRequest request) { return authority.resolveOwnedResource(realm, request); }
                @Override public IdentityAuditReceipt appendAudit(TokenUsageAuditEvent event) { return authority.appendOwnedAudit(realm, event); }
            };
        };
    }

    @Bean("localDynamicHumanIssuerTrustProvider")
    @Primary
    DynamicHumanIssuerTrustProvider localDynamicHumanIssuerTrustProvider(
            @Qualifier("tenantIssuerService") TenantIssuerService issuers,
            @Qualifier("oAuthSigningKeyRepository") OAuthSigningKeyRepository signingKeys,
            @Qualifier("idpClock") Clock clock) {
        return issuer -> {
            if (issuer == null || issuer.isBlank()) {
                return Optional.empty();
            }
            URI issuerUri;
            try {
                issuerUri = URI.create(issuer);
            } catch (IllegalArgumentException invalid) {
                return Optional.empty();
            }
            if (!OAuthHumanIssuerBindingBO.isHumanOrigin(issuerUri)) {
                return Optional.empty();
            }
            top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO realm;
            try {
                realm = issuers.resolveExactIssuer(issuerUri);
            } catch (RuntimeException notFound) {
                return Optional.empty();
            }
            if (realm == null || realm.getBusinessTenantId() == null) {
                return Optional.empty();
            }
            String tenantId = Long.toString(realm.getBusinessTenantId());
            var trusted = new TrustedIssuerRegistry.TrustedIssuerVO(
                    issuerUri, issuerUri.resolve("/.well-known/jwks.json"),
                    realm.getRealmKey(), TrustedIssuerRegistry.RealmType.TENANT, tenantId,
                    TrustedIssuerRegistry.Status.ACTIVE, Math.max(1L, realm.getTrustVersion()));
            JWKSource<SecurityContext> jwkSource = (selector, ctx) -> {
                var now = clock.instant();
                var keys = signingKeys.findByStatuses(realm, VERIFICATION_KEY_STATUSES, 0L, 8);
                List<JWK> publicKeys = new java.util.ArrayList<>();
                for (var key : keys) {
                    if (key.getStatus() == OAuthKeyStatusEnum.ACTIVE
                            || (key.getStatus() == OAuthKeyStatusEnum.VERIFY_ONLY
                                    && key.getVerifyUntil() != null && key.getVerifyUntil().isAfter(now))) {
                        try {
                            JWK parsed = JWK.parse(key.getPublicJwk().toString());
                            if (parsed instanceof RSAKey rsa) {
                                publicKeys.add(rsa.toPublicJWK());
                            }
                        } catch (Exception failure) {
                            throw new KeySourceException("Failed to parse local tenant public JWK", failure);
                        }
                    }
                }
                return selector.select(new JWKSet(publicKeys));
            };
            return Optional.of(new DynamicHumanIssuerTrustProvider.ResolvedDynamicIssuer(trusted, jwkSource));
        };
    }
}

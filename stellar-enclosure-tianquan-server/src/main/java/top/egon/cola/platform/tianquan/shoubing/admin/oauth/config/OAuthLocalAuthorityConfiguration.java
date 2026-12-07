package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.TenantIssuerService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityService;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateResponse;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClient;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

/**
 * In-process {@link IdentityAuthorityClientResolver} for the unified Tianquan IAM server.
 * Routes both IdP self-verification and RBAC3 {@code PermissionRuntimeProofService} directly
 * to the local {@link OAuthAuthorityService} without HTTP hops.
 */
@Configuration(value = "OAuthLocalAuthorityConfiguration", proxyBeanMethods = false)
public class OAuthLocalAuthorityConfiguration {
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
}

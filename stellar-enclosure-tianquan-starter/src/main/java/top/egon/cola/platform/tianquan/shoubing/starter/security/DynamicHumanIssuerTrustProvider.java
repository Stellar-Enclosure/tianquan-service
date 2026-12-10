package top.egon.cola.platform.tianquan.shoubing.starter.security;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import java.util.Optional;

/**
 * Resolves active human-origin tenant issuers (e.g. {@code https://auth-test1...}) dynamically
 * without requiring static per-tenant {@code trusted-issuers} or {@code jwks.json} entries.
 */
@FunctionalInterface
public interface DynamicHumanIssuerTrustProvider {

    Optional<ResolvedDynamicIssuer> resolve(String issuer);

    record ResolvedDynamicIssuer(
            TrustedIssuerRegistry.TrustedIssuerVO issuer,
            JWKSource<SecurityContext> jwkSource) {
    }
}

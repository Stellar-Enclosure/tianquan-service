package top.egon.cola.platform.tianquan.infrastructure.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import top.egon.cola.platform.tianquan.auth.starter.TianquanJwtVerifier;

/**
 * Wires {@link TianquanJwtIssuerService}'s in-memory public keys directly into
 * {@link TianquanJwtVerifier} inside {@code tianquan-service} so self-verification
 * never makes an HTTP loopback request.
 */
@Configuration(proxyBeanMethods = false)
public class TianquanJwtIssuerConfiguration {

    @Bean("tianquanLocalJwksKeySource")
    @Primary
    public TianquanJwtVerifier.JwksKeySource tianquanLocalJwksKeySource(TianquanJwtIssuerService issuerService) {
        return issuerService::verificationPublicKeys;
    }
}

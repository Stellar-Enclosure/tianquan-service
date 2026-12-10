package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validator;
import java.time.Clock;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterAutoConfiguration;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceOAuth2Client;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.ServiceAccessTokenVerifier;

@AutoConfiguration(after = IdpStarterAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "egon.cola.platform.tianquan.shoubing", name = "enabled", havingValue = "true")
public class TenantIngressAutoConfiguration {
    @Bean("tenantIngressProperties")
    @ConfigurationProperties(TenantIngressProperties.PREFIX)
    TenantIngressProperties tenantIngressProperties() {
        return new TenantIngressProperties();
    }

    @Bean("tenantIngressErrorWriter")
    @ConditionalOnMissingBean(TenantIngressErrorWriter.class)
    TenantIngressErrorWriter tenantIngressErrorWriter(@Qualifier("jacksonObjectMapper") ObjectMapper mapper) {
        return new TenantIngressErrorWriter(mapper);
    }

    @Bean("tenantIngressMaterialCodec")
    TenantIngressMaterialCodec tenantIngressMaterialCodec(@Qualifier("jacksonObjectMapper") ObjectMapper mapper) {
        return new TenantIngressMaterialCodec(mapper);
    }

    @Bean("tenantIngressSnapshotLeaseStore")
    TenantIngressSnapshotLeaseStore tenantIngressSnapshotLeaseStore(TenantIngressMaterialCodec codec) {
        return new TenantIngressSnapshotLeaseStore(codec, System::nanoTime);
    }

    @Bean("tenantIngressContextFilterRegistration")
    FilterRegistrationBean<TenantIngressContextFilter> tenantIngressContextFilterRegistration(
            TenantIngressProperties properties, TenantIngressSnapshotLeaseStore store, TenantIngressErrorWriter errors,
            Environment environment, ObjectProvider<TenantIngressControlAuthentication> control) {
        return contextFilterRegistration(properties, store, errors, environment, control.getIfAvailable());
    }

    FilterRegistrationBean<TenantIngressContextFilter> tenantIngressContextFilterRegistration(
            TenantIngressProperties properties, TenantIngressSnapshotLeaseStore store, TenantIngressErrorWriter errors,
            Environment environment) {
        return contextFilterRegistration(properties, store, errors, environment, null);
    }

    private static FilterRegistrationBean<TenantIngressContextFilter> contextFilterRegistration(
            TenantIngressProperties properties, TenantIngressSnapshotLeaseStore store, TenantIngressErrorWriter errors,
            Environment environment, TenantIngressControlAuthentication control) {
        if (properties.isEnabled() && (properties.getReceiver() == null
                || !"none".equalsIgnoreCase(environment.getProperty("server.forward-headers-strategy")))) {
            throw new IllegalStateException("Tenant ingress requires a receiver and explicit NONE forwarding");
        }
        var filter = new FilterRegistrationBean<>(new TenantIngressContextFilter(properties, store, errors, control));
        filter.setName("tenantIngressContextFilter");
        filter.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        filter.setAsyncSupported(true);
        return filter;
    }

    @Configuration(value = "tenantIngressEnabledConfiguration", proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = TenantIngressProperties.PREFIX, name = "enabled", havingValue = "true")
    static class EnabledConfiguration {
        @Bean(name = "tenantIngressRemoteLeaseSource", destroyMethod = "close")
        @ConditionalOnProperty(prefix = TenantIngressProperties.PREFIX, name = "feed-url")
        @ConditionalOnMissingBean(TenantIngressSnapshotLeaseSource.class)
        HttpTenantIngressSnapshotLeaseSource tenantIngressRemoteLeaseSource(TenantIngressProperties properties,
                @Qualifier("idpStarterProperties") IdpStarterProperties idp,
                @Qualifier("idpServiceOAuth2Client") IdpServiceOAuth2Client oauth,
                @Qualifier("jacksonObjectMapper") ObjectMapper mapper) {
            return new HttpTenantIngressSnapshotLeaseSource(properties, idp.getServiceClient().getAppId(), oauth, mapper);
        }

        @Bean(name = "tenantIngressSnapshotPoller", initMethod = "start", destroyMethod = "close")
        TenantIngressSnapshotPoller tenantIngressSnapshotPoller(ObjectProvider<TenantIngressSnapshotLeaseSource> source,
                TenantIngressSnapshotLeaseStore store, TenantIngressProperties properties) {
            return new TenantIngressSnapshotPoller(source.getIfAvailable(), store, properties.getInstanceId());
        }

        @Bean("tenantIngressDynamicHumanIssuerTrustProvider")
        @ConditionalOnMissingBean(top.egon.cola.platform.tianquan.shoubing.starter.security.DynamicHumanIssuerTrustProvider.class)
        top.egon.cola.platform.tianquan.shoubing.starter.security.DynamicHumanIssuerTrustProvider tenantIngressDynamicHumanIssuerTrustProvider(
                TenantIngressSnapshotLeaseStore store,
                @Qualifier("idpTransportBindingRegistry") ObjectProvider<top.egon.cola.platform.tianquan.shoubing.starter.client.IdpTransportBindingRegistry> transportBindings,
                @Qualifier("idpClock") Clock clock) {
            var registry = transportBindings.getIfAvailable();
            var baseUri = registry == null ? null : registry.firstHttpAuthorityOrigin().orElse(null);
            return new TenantIngressDynamicHumanIssuerTrustProvider(store, baseUri, clock);
        }
    }

    @Configuration(value = "tenantIngressControlConfiguration", proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = TenantIngressProperties.PREFIX,
            name = {"enabled", "control.enabled"}, havingValue = "true")
    static class ControlConfiguration {
        @Bean("tenantIngressControlAuthentication")
        TenantIngressControlAuthentication controlAuthentication(
                @Qualifier("serviceAccessTokenVerifier") ServiceAccessTokenVerifier serviceVerifier,
                @Qualifier("idpObservedVerificationComponent") IdpObservedVerificationComponent observations,
                @Qualifier("idpStarterProperties") IdpStarterProperties idp,
                @Qualifier("idpClock") Clock clock,
                @Qualifier("tenantIngressProperties") TenantIngressProperties properties) {
            return TenantIngressControlAuthentication.create(serviceVerifier, observations,
                    properties.getControl().getPublisher(), idp.getResourceUri(), clock);
        }

        @Bean(name = "tenantIngressPreloadControlEndpoint", initMethod = "start", destroyMethod = "close")
        TenantIngressPreloadControlEndpoint preloadControlEndpoint(
                @Qualifier("tenantIngressProperties") TenantIngressProperties properties, SslBundles bundles,
                @Qualifier("tenantIngressSnapshotPoller") TenantIngressSnapshotPoller poller,
                @Qualifier("tenantIngressSnapshotLeaseStore") TenantIngressSnapshotLeaseStore store,
                @Qualifier("tenantIngressControlAuthentication") TenantIngressControlAuthentication authentication,
                @Qualifier("defaultValidator") Validator validator,
                @Qualifier("jacksonObjectMapper") ObjectMapper mapper,
                ObjectProvider<TenantIngressSnapshotLeaseSource> source) {
            String bundle = properties.getControl().getSslBundle();
            if (bundle == null || bundle.isBlank() || source.getIfAvailable() == null) {
                throw new IllegalStateException("Tenant ingress control requires a fixed TLS bundle and lease source");
            }
            return TenantIngressPreloadControlEndpoint.create(properties, bundles.getBundle(bundle).createSslContext(),
                    poller, store, authentication, new ValidationUtils(validator), mapper);
        }
    }
}

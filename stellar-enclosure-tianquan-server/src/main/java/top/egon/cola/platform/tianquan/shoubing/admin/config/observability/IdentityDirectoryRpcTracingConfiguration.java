package top.egon.cola.platform.tianquan.shoubing.admin.config.observability;

import io.opentelemetry.api.OpenTelemetry;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import io.grpc.ServerInterceptor;

@Configuration(value = "shoubingIdentityDirectoryRpcTracingConfiguration", proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "stellar.rpc.observability", name = "enabled", havingValue = "true")
class IdentityDirectoryRpcTracingConfiguration {
    @Bean(name = "identityDirectoryRpcTracingInterceptor")
    @Order(Ordered.HIGHEST_PRECEDENCE)
    ServerInterceptor interceptor(@Qualifier("openTelemetrySdk") OpenTelemetry telemetry) {
        return new IdentityDirectoryRpcTracingInterceptor(telemetry);
    }
}

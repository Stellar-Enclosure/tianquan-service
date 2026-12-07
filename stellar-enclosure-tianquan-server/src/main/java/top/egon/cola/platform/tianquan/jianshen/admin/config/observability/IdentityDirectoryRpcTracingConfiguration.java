package top.egon.cola.platform.tianquan.jianshen.admin.config.observability;

import io.opentelemetry.api.OpenTelemetry;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import top.egon.cola.component.rpc.consumer.interceptor.RpcClientInterceptorFactory;

@Configuration(value = "jianshenIdentityDirectoryRpcTracingConfiguration", proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "stellar.rpc.observability", name = "enabled", havingValue = "true")
class IdentityDirectoryRpcTracingConfiguration {
    @Bean(name = "identityDirectoryRpcTracingFactory")
    RpcClientInterceptorFactory factory(@Qualifier("openTelemetrySdk") OpenTelemetry telemetry) {
        return invocation -> new IdentityDirectoryRpcTracingInterceptor(telemetry);
    }
}

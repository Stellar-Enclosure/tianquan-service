package top.egon.cola.platform.tianquan.jianshen.admin.config.observability;

import com.zaxxer.hikari.HikariDataSource;
import com.zaxxer.hikari.metrics.micrometer.MicrometerMetricsTrackerFactory;
import io.micrometer.core.instrument.Metrics;
import java.util.Map;
import org.aopalliance.intercept.MethodInterceptor;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaPhysicalDataSourceFactory;

/** Attaches the vendor metrics tracker at physical-pool creation, before native role guards wrap it. */
@Configuration(value = "jianshenPhysicalDataSourceMetricsConfiguration", proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "stellar.observability.pool-metrics", name = "enabled", havingValue = "true")
class PhysicalDataSourceMetricsConfiguration {
    @Bean(name = "jianshenPhysicalDataSourceMetricsPostProcessor")
    @ConditionalOnMissingBean(name = "physicalDataSourceMetricsPostProcessor")
    static BeanPostProcessor poolMetrics() {
        return new BeanPostProcessor() {
            @Override
            public Object postProcessAfterInitialization(Object bean, String name) {
                if (!"egonColaPhysicalDataSourceFactory".equals(name)
                        || !(bean instanceof EgonColaPhysicalDataSourceFactory)) {
                    return bean;
                }
                ProxyFactory proxy = new ProxyFactory(bean);
                proxy.setProxyTargetClass(true);
                proxy.addAdvice((MethodInterceptor) invocation -> {
                    Object result = invocation.proceed();
                    if ("create".equals(invocation.getMethod().getName()) && result instanceof Map<?, ?> sources) {
                        for (Object source : sources.values()) {
                            if (source instanceof HikariDataSource hikari && hikari.getMetricsTrackerFactory() == null) {
                                hikari.setMetricsTrackerFactory(new MicrometerMetricsTrackerFactory(Metrics.globalRegistry));
                            }
                        }
                    }
                    return result;
                });
                return proxy.getProxy();
            }
        };
    }
}

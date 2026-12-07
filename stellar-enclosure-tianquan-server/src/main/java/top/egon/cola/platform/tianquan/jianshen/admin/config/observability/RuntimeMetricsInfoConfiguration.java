package top.egon.cola.platform.tianquan.jianshen.admin.config.observability;

import io.micrometer.core.instrument.Metrics;
import io.micrometer.core.instrument.config.MeterFilter;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.util.LinkedHashMap;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.actuate.info.InfoContributor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.micrometer.metrics.autoconfigure.MetricsProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.ApplicationListener;
import org.springframework.core.env.Environment;

/** Opt-in, bounded metrics configuration facts; never exports arbitrary environment or datasource values. */
@Configuration(value = "runtimeMetricsInfoConfiguration", proxyBeanMethods = false)
@Slf4j
@ConditionalOnProperty(prefix = "stellar.observability", name = "diagnostics-enabled", havingValue = "true")
class RuntimeMetricsInfoConfiguration {
    @Bean(name = "runtimeMetricsFactsListener")
    ApplicationListener<ApplicationReadyEvent> factsListener(
            @Qualifier("runtimeMetricsInfoContributor") InfoContributor contributor) {
        return event -> {
            var builder = new org.springframework.boot.actuate.info.Info.Builder();
            contributor.contribute(builder);
            log.info("Stellar bounded metric facts {}", builder.build().getDetails());
        };
    }

    @Bean(name = "runtimeMetricsInfoContributor")
    InfoContributor info(
            @Qualifier("prometheusMeterRegistry") PrometheusMeterRegistry registry,
            @Qualifier("management.metrics-org.springframework.boot.micrometer.metrics.autoconfigure.MetricsProperties")
            MetricsProperties properties,
            @Qualifier("environment") Environment environment,
            List<MeterFilter> filters) {
        return builder -> {
            var facts = new LinkedHashMap<String, Object>();
            facts.put("httpHistogramRequested", Boolean.parseBoolean(environment.getProperty(
                    "management.metrics.distribution.percentiles-histogram.http.server.requests", "false")));
            facts.put("httpHistogramBound", Boolean.TRUE.equals(
                    properties.getDistribution().getPercentilesHistogram().get("http.server.requests")));
            facts.put("filterTypes", filters.stream().map(f -> f.getClass().getSimpleName()).distinct().sorted().limit(32).toList());
            facts.put("registryType", registry.getClass().getSimpleName());
            facts.put("globalRegistryCount", Metrics.globalRegistry.getRegistries().size());
            facts.put("globalContainsRegistry", Metrics.globalRegistry.getRegistries().contains(registry));
            facts.put("httpMeterNames", registry.getMeters().stream().map(m -> m.getId().getName())
                    .filter(name -> name.startsWith("http.")).distinct().sorted().limit(16).toList());
            facts.put("httpHistogramBucketSamples", registry.scrape().lines()
                    .filter(line -> line.startsWith("http_server_requests_seconds_bucket{")).count());
            builder.withDetail("stellarMetrics", facts);
        };
    }
}

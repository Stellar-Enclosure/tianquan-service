package top.egon.cola.platform.tianquan.auth.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.redisson.Redisson;
import org.redisson.api.RedissonClient;
import org.redisson.config.ClusterServersConfig;
import org.redisson.config.Config;
import org.redisson.config.SingleServerConfig;
import org.springframework.aop.Advisor;
import org.springframework.aop.support.ComposablePointcut;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Role;
import org.springframework.core.Ordered;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScope;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeMethodInterceptor;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeProvider;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanHttpDataScopeClient;

import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Clock;

/**
 * Spring Boot auto-configuration for unified Tianquan JWT verification, isolated Redisson session store,
 * and OAuth2 client_credentials token management.
 */
@Slf4j
@AutoConfiguration
@EnableConfigurationProperties(TianquanAuthProperties.class)
@ConditionalOnProperty(prefix = "tianquan.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
public class TianquanAuthAutoConfiguration {

    @Bean("tianquanSessionStore")
    @ConditionalOnMissingBean(TianquanSessionStore.class)
    public TianquanSessionStore tianquanSessionStore(
            TianquanAuthProperties properties,
            ObjectProvider<ObjectMapper> objectMapperProvider
    ) {
        ObjectMapper mapper = resolveObjectMapper(objectMapperProvider);
        TianquanAuthProperties.RedisProperties redis = properties.getRedis();
        if (!redis.isEnabled()) {
            log.info("TianquanAuth session store initialized in-memory (tianquan.auth.redis.enabled=false)");
            return new InMemoryTianquanSessionStore();
        }
        RedissonClient client = createDedicatedRedisson(redis);
        log.info("TianquanAuth session store connected to Redis (cluster={}, ssl={}, host={}:{}, keyPrefix={})",
                redis.isCluster(), redis.isSsl(), redis.getHost(), redis.getPort(), redis.getKeyPrefix());
        return new RedissonTianquanSessionStore(client, mapper, redis.getKeyPrefix(), true);
    }

    @Bean("tianquanJwksKeySource")
    @ConditionalOnMissingBean(TianquanJwtVerifier.JwksKeySource.class)
    public TianquanJwtVerifier.JwksKeySource tianquanJwksKeySource(TianquanAuthProperties properties) {
        return TianquanJwtVerifier.createHttpJwksSource(properties.getJwksUri(), properties.getTrustCertPath());
    }

    @Bean("tianquanJwtVerifier")
    @ConditionalOnMissingBean(TianquanJwtVerifier.class)
    public TianquanJwtVerifier tianquanJwtVerifier(
            TianquanAuthProperties properties,
            TianquanSessionStore sessionStore,
            TianquanJwtVerifier.JwksKeySource keySource,
            ObjectProvider<Clock> clockProvider
    ) {
        Clock clock = resolveClock(clockProvider);
        return new TianquanJwtVerifier(properties, sessionStore, keySource, clock);
    }

    @Bean("tianquanClientCredentialsClient")
    @ConditionalOnMissingBean(TianquanClientCredentialsClient.class)
    public TianquanClientCredentialsClient tianquanClientCredentialsClient(
            TianquanAuthProperties properties,
            ObjectProvider<ObjectMapper> objectMapperProvider,
            ObjectProvider<Clock> clockProvider
    ) {
        ObjectMapper mapper = resolveObjectMapper(objectMapperProvider);
        Clock clock = resolveClock(clockProvider);
        return new TianquanClientCredentialsClient(properties, mapper, clock);
    }

    @Bean("tianquanDataScopeProvider")
    @ConditionalOnMissingBean(TianquanDataScopeProvider.class)
    @ConditionalOnProperty(prefix = "tianquan.auth.data-scope", name = "enabled", havingValue = "true", matchIfMissing = true)
    public TianquanDataScopeProvider tianquanDataScopeProvider(
            TianquanAuthProperties properties,
            ObjectProvider<ObjectMapper> objectMapperProvider,
            ObjectProvider<Clock> clockProvider
    ) {
        ObjectMapper mapper = resolveObjectMapper(objectMapperProvider);
        Clock clock = resolveClock(clockProvider);
        return new TianquanHttpDataScopeClient(properties, mapper, clock);
    }

    @Bean("tianquanDataScopeAdvisor")
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnProperty(prefix = "tianquan.auth.data-scope", name = "enabled", havingValue = "true", matchIfMissing = true)
    public static Advisor tianquanDataScopeAdvisor(
            ObjectProvider<TianquanDataScopeProvider> dataScopeProvider,
            ObjectProvider<TianquanAuthProperties> propertiesProvider
    ) {
        ComposablePointcut pointcut = new ComposablePointcut(
                AnnotationMatchingPointcut.forMethodAnnotation(TianquanDataScope.class)
        ).union(AnnotationMatchingPointcut.forClassAnnotation(TianquanDataScope.class));
        DefaultPointcutAdvisor advisor = new DefaultPointcutAdvisor(
                pointcut,
                new TianquanDataScopeMethodInterceptor(dataScopeProvider, propertiesProvider)
        );
        advisor.setOrder(Ordered.HIGHEST_PRECEDENCE + 50);
        return advisor;
    }

    private static ObjectMapper resolveObjectMapper(ObjectProvider<ObjectMapper> provider) {
        return provider.getIfUnique(() -> provider.orderedStream().findFirst().orElseGet(ObjectMapper::new));
    }

    private static Clock resolveClock(ObjectProvider<Clock> provider) {
        return provider.getIfUnique(Clock::systemUTC);
    }

    private static RedissonClient createDedicatedRedisson(TianquanAuthProperties.RedisProperties redis) {
        Config config = new Config();
        String scheme = redis.isSsl() ? "rediss://" : "redis://";
        String address = scheme + redis.getHost().trim() + ":" + redis.getPort();
        TrustManagerFactory tmf = redis.isSsl() ? loadTrustManagerFactory(redis.getTrustCertPath()) : null;

        if (redis.isCluster()) {
            ClusterServersConfig cluster = config.useClusterServers()
                    .addNodeAddress(address)
                    .setScanInterval(5000)
                    .setMasterConnectionPoolSize(Math.max(2, redis.getPoolSize()))
                    .setMasterConnectionMinimumIdleSize(Math.max(1, redis.getMinIdleSize()))
                    .setSlaveConnectionPoolSize(Math.max(2, redis.getPoolSize()))
                    .setSlaveConnectionMinimumIdleSize(Math.max(1, redis.getMinIdleSize()))
                    .setConnectTimeout(5000)
                    .setTimeout(3000);
            if (redis.getUsername() != null && !redis.getUsername().isBlank()) {
                cluster.setUsername(redis.getUsername().trim());
            }
            if (redis.getPassword() != null && !redis.getPassword().isBlank()) {
                cluster.setPassword(redis.getPassword());
            }
            if (tmf != null) {
                config.setSslTrustManagerFactory(tmf);
            }
        } else {
            SingleServerConfig single = config.useSingleServer()
                    .setAddress(address)
                    .setConnectionPoolSize(Math.max(2, redis.getPoolSize()))
                    .setConnectionMinimumIdleSize(Math.max(1, redis.getMinIdleSize()))
                    .setConnectTimeout(5000)
                    .setTimeout(3000);
            if (redis.getUsername() != null && !redis.getUsername().isBlank()) {
                single.setUsername(redis.getUsername().trim());
            }
            if (redis.getPassword() != null && !redis.getPassword().isBlank()) {
                single.setPassword(redis.getPassword());
            }
            if (tmf != null) {
                config.setSslTrustManagerFactory(tmf);
            }
        }
        return Redisson.create(config);
    }

    private static TrustManagerFactory loadTrustManagerFactory(String certPath) {
        if (certPath == null || certPath.isBlank()) {
            return null;
        }
        Path p = Path.of(certPath.trim());
        if (!Files.isReadable(p)) {
            return null;
        }
        try {
            byte[] pem = Files.readAllBytes(p);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int idx = 0;
            for (Certificate cert : cf.generateCertificates(new ByteArrayInputStream(pem))) {
                ks.setCertificateEntry("redis-ca-" + (++idx), cert);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            return tmf;
        } catch (Exception ex) {
            log.warn("Could not initialize custom Redis TLS TrustManagerFactory from {}: {}", certPath, ex.getMessage());
            return null;
        }
    }
}

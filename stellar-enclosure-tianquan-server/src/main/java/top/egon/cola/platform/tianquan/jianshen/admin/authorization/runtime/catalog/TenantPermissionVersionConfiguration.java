package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import org.redisson.api.RedissonClient;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;

@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.catalog-runtime.permission-version", name = "enabled", havingValue = "true")
class TenantPermissionVersionConfiguration {
    @Bean
    TenantPermissionVersionCoordinator tenantPermissionVersionCoordinator(ListableBeanFactory beans) {
        var redisson = beans.getBeanProvider(RedissonClient.class);
        if (beans.getBeanNamesForType(RedissonClient.class, true, false).length > 0) {
            return new TenantPermissionVersionCoordinator(
                    key -> redisson.getObject().getAtomicLong(key).get(),
                    key -> redisson.getObject().getAtomicLong(key).incrementAndGet(),
                    TenantPermissionVersionCoordinator.TIMEOUT);
        }
        var templates = beans.getBeanProvider(StringRedisTemplate.class);
        if (beans.getBeanNamesForType(StringRedisTemplate.class, true, false).length > 0) {
            return new TenantPermissionVersionCoordinator(
                    key -> {
                        String version = templates.getObject().opsForValue().get(key);
                        return version == null ? 0L : Long.parseLong(version);
                    },
                    key -> templates.getObject().opsForValue().increment(key),
                    TenantPermissionVersionCoordinator.TIMEOUT);
        }
        return new TenantPermissionVersionCoordinator(null, null, TenantPermissionVersionCoordinator.TIMEOUT);
    }
}

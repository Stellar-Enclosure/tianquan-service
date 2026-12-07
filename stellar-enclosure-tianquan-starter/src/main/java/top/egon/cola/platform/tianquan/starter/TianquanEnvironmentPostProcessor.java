package top.egon.cola.platform.tianquan.starter;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Maps unified {@code egon.tianquan.*} settings and pragmatic balanced defaults onto the underlying
 * identity ({@code egon.cola.platform.tianquan.shoubing.*}) and authorization
 * ({@code egon.cola.platform.tianquan.jianshen.*}) runtime properties.
 *
 * <p>The synthesized {@link MapPropertySource} is appended last so any explicit service-level
 * overrides continue to take precedence.</p>
 */
public class TianquanEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    public static final String PROPERTY_SOURCE_NAME = "tianquanUnifiedDefaults";

    private static final String SHOUBING_PREFIX = "egon.cola.platform.tianquan.shoubing.";
    private static final String JIANSHEN_PREFIX = "egon.cola.platform.tianquan.jianshen.";

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        TianquanStarterProperties props = Binder.get(environment)
                .bind("egon.tianquan", TianquanStarterProperties.class)
                .orElseGet(TianquanStarterProperties::new);

        Map<String, Object> defaults = new LinkedHashMap<>();

        if (props.isEnabled()) {
            defaults.put(SHOUBING_PREFIX + "enabled", true);
            defaults.put(JIANSHEN_PREFIX + "enabled", true);
        }

        String baseUrl = props.normalizedServerUrl();
        if (baseUrl != null) {
            defaults.put(SHOUBING_PREFIX + "issuer", baseUrl);
            defaults.put(SHOUBING_PREFIX + "jwk-set-uri", props.resolvedJwkSetUri());
            defaults.put(JIANSHEN_PREFIX + "authorization.endpoint", baseUrl);
        }

        if (props.getAppCode() != null && !props.getAppCode().isBlank()) {
            String appCode = props.getAppCode().trim();
            defaults.put(JIANSHEN_PREFIX + "system-code", appCode);
            defaults.put(SHOUBING_PREFIX + "resource-server-id", appCode);
            defaults.put(SHOUBING_PREFIX + "resource-uri", "urn:stellar:app:" + appCode);
        }

        // Balanced cache defaults
        defaults.put(SHOUBING_PREFIX + "jwks-cache.ttl", props.getJwksCacheTtl().toString());
        defaults.put(SHOUBING_PREFIX + "revocation-cache.ttl", props.getRevocationCache().getTtl().toString());
        defaults.put(SHOUBING_PREFIX + "revocation-cache.max-size", props.getRevocationCache().getMaxSize());

        defaults.put(JIANSHEN_PREFIX + "authorization.snapshot-cache.ttl", props.getSnapshotCache().getTtl().toString());
        defaults.put(JIANSHEN_PREFIX + "authorization.snapshot-cache.max-size", props.getSnapshotCache().getMaxSize());
        defaults.put(JIANSHEN_PREFIX + "authorization.service-policy-cache.ttl", props.getSnapshotCache().getTtl().toString());
        defaults.put(JIANSHEN_PREFIX + "authorization.service-policy-cache.max-size", props.getSnapshotCache().getMaxSize());

        // Async audit delivery defaults (only propagate enabled=false explicitly so receiver validation stays intact)
        defaults.put(SHOUBING_PREFIX + "usage-observation.delivery-mode", props.getAudit().getDeliveryMode().name());
        defaults.put(SHOUBING_PREFIX + "usage-observation.async-queue-capacity", props.getAudit().getAsyncQueueCapacity());
        if (!props.getAudit().isEnabled()) {
            defaults.put(SHOUBING_PREFIX + "usage-observation.enabled", false);
        }

        // Pragmatic field enforcement & runtime defaults
        defaults.put(JIANSHEN_PREFIX + "field-enforcement.mode", props.getFieldEnforcement().getMode().name());
        defaults.put(JIANSHEN_PREFIX + "runtime.verify-deployment-binding", props.getRuntime().isVerifyDeploymentBinding());

        // Startup catalog sync defaults
        defaults.put(JIANSHEN_PREFIX + "catalog-sync.on-startup", props.getCatalogSync().isOnStartup());
        String catalogSyncEndpoint = props.resolvedCatalogSyncEndpoint();
        if (catalogSyncEndpoint != null) {
            defaults.put(JIANSHEN_PREFIX + "catalog-sync.endpoint", catalogSyncEndpoint);
        }

        environment.getPropertySources().remove(PROPERTY_SOURCE_NAME);
        environment.getPropertySources().addLast(new MapPropertySource(PROPERTY_SOURCE_NAME, defaults));
    }
}

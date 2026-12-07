package top.egon.cola.platform.tianquan.starter;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.env.MockEnvironment;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class TianquanEnvironmentPostProcessorTest {

    private final TianquanEnvironmentPostProcessor processor = new TianquanEnvironmentPostProcessor();

    @Test
    void mapsUnifiedPropertiesAndBalancedDefaultsToUnderlyingRuntimes() {
        MockEnvironment env = new MockEnvironment();
        env.setProperty("egon.tianquan.enabled", "true");
        env.setProperty("egon.tianquan.server-url", "http://tianquan-server:18120/");
        env.setProperty("egon.tianquan.app-code", "tianshu");

        processor.postProcessEnvironment(env, new SpringApplication());

        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.enabled", Boolean.class)).isTrue();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.enabled", Boolean.class)).isTrue();
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.issuer"))
                .isEqualTo("http://tianquan-server:18120");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.jwk-set-uri"))
                .isEqualTo("http://tianquan-server:18120/oauth2/jwks");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.resource-server-id"))
                .isEqualTo("tianshu");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.resource-uri"))
                .isEqualTo("urn:stellar:app:tianshu");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.system-code"))
                .isEqualTo("tianshu");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.authorization.endpoint"))
                .isEqualTo("http://tianquan-server:18120");

        // Balanced cache, audit, field, runtime, and catalog sync defaults
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.jwks-cache.ttl")).isEqualTo("PT5M");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.revocation-cache.ttl")).isEqualTo("PT15S");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.revocation-cache.max-size", Integer.class))
                .isEqualTo(10_000);
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.authorization.snapshot-cache.ttl"))
                .isEqualTo("PT20S");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.authorization.snapshot-cache.max-size", Integer.class))
                .isEqualTo(5_000);
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.usage-observation.delivery-mode"))
                .isEqualTo("ASYNC");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.usage-observation.async-queue-capacity", Integer.class))
                .isEqualTo(4096);
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.field-enforcement.mode"))
                .isEqualTo("SENSITIVE_ONLY");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.runtime.verify-deployment-binding", Boolean.class))
                .isFalse();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.catalog-sync.on-startup", Boolean.class))
                .isTrue();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.catalog-sync.endpoint"))
                .isEqualTo("http://tianquan-server:18120");
    }

    @Test
    void respectsExplicitLegacyOverridesAndCustomUnifiedSettings() {
        MockEnvironment env = new MockEnvironment();
        env.getPropertySources().addFirst(new MapPropertySource("userOverrides", Map.of(
                "egon.tianquan.enabled", "true",
                "egon.tianquan.server-url", "https://iam.stellar.local",
                "egon.tianquan.app-code", "yuheng",
                "egon.tianquan.revocation-cache.ttl", "30s",
                "egon.tianquan.snapshot-cache.ttl", "45s",
                "egon.tianquan.audit.enabled", "false",
                "egon.tianquan.field-enforcement.mode", "STRICT",
                "egon.tianquan.runtime.verify-deployment-binding", "true",
                "egon.tianquan.catalog-sync.endpoint", "http://catalog-override:18120",
                "egon.cola.platform.tianquan.shoubing.resource-uri", "https://api.yuheng.local"
        )));

        processor.postProcessEnvironment(env, new SpringApplication());

        // Explicit legacy property wins because synthesized defaults are added last
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.resource-uri"))
                .isEqualTo("https://api.yuheng.local");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.revocation-cache.ttl")).isEqualTo("PT30S");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.authorization.snapshot-cache.ttl"))
                .isEqualTo("PT45S");
        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.usage-observation.enabled", Boolean.class))
                .isFalse();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.field-enforcement.mode")).isEqualTo("STRICT");
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.runtime.verify-deployment-binding", Boolean.class))
                .isTrue();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.catalog-sync.endpoint"))
                .isEqualTo("http://catalog-override:18120");
    }

    @Test
    void doesNotForceEnableUnderlyingStartersWhenUnifiedStarterIsDisabled() {
        MockEnvironment env = new MockEnvironment();

        processor.postProcessEnvironment(env, new SpringApplication());

        assertThat(env.getProperty("egon.cola.platform.tianquan.shoubing.enabled")).isNull();
        assertThat(env.getProperty("egon.cola.platform.tianquan.jianshen.enabled")).isNull();
    }
}

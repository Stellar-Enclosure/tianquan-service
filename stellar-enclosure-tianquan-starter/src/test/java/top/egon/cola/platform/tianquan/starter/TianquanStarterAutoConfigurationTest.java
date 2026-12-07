package top.egon.cola.platform.tianquan.starter;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import top.egon.cola.platform.tianquan.core.TianquanScopeCompiler;
import top.egon.cola.platform.tianquan.jianshen.starter.field.FieldEnforcementMode;
import top.egon.cola.platform.tianquan.shoubing.starter.audit.OAuthUsageObservationProperties;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

class TianquanStarterAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(TianquanStarterAutoConfiguration.class));

    @Test
    void bindsPragmaticBalancedDefaultsWhenEnabled() {
        contextRunner
                .withPropertyValues(
                        "egon.tianquan.enabled=true",
                        "egon.tianquan.server-url=http://tianquan-server:18120",
                        "egon.tianquan.app-code=yaoguang"
                )
                .run(context -> {
                    assertThat(context).hasSingleBean(TianquanStarterProperties.class);
                    assertThat(context).hasSingleBean(TianquanScopeCompiler.class);

                    TianquanStarterProperties props = context.getBean(TianquanStarterProperties.class);
                    assertThat(props.isEnabled()).isTrue();
                    assertThat(props.getServerUrl()).isEqualTo("http://tianquan-server:18120");
                    assertThat(props.getAppCode()).isEqualTo("yaoguang");
                    assertThat(props.getJwksCacheTtl()).isEqualTo(Duration.ofSeconds(300));
                    assertThat(props.getRevocationCache().getTtl()).isEqualTo(Duration.ofSeconds(15));
                    assertThat(props.getRevocationCache().getMaxSize()).isEqualTo(10_000);
                    assertThat(props.getSnapshotCache().getTtl()).isEqualTo(Duration.ofSeconds(20));
                    assertThat(props.getSnapshotCache().getMaxSize()).isEqualTo(5_000);
                    assertThat(props.getAudit().isEnabled()).isTrue();
                    assertThat(props.getAudit().getDeliveryMode())
                            .isEqualTo(OAuthUsageObservationProperties.DeliveryMode.ASYNC);
                    assertThat(props.getAudit().getAsyncQueueCapacity()).isEqualTo(4096);
                    assertThat(props.getFieldEnforcement().getMode())
                            .isEqualTo(FieldEnforcementMode.SENSITIVE_ONLY);
                    assertThat(props.getRuntime().isVerifyDeploymentBinding()).isFalse();
                    assertThat(props.getCatalogSync().isOnStartup()).isTrue();
                    assertThat(props.resolvedCatalogSyncEndpoint()).isEqualTo("http://tianquan-server:18120");
                });
    }

    @Test
    void remainsInactiveWhenNotEnabled() {
        contextRunner.run(context -> {
            assertThat(context).doesNotHaveBean(TianquanStarterProperties.class);
            assertThat(context).doesNotHaveBean(TianquanScopeCompiler.class);
        });
    }
}

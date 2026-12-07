package top.egon.cola.platform.tianquan.starter;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import top.egon.cola.platform.tianquan.core.TianquanScopeCompiler;
import top.egon.cola.platform.tianquan.jianshen.starter.autoconfigure.Rbac3RuntimeAutoConfiguration;
import top.egon.cola.platform.tianquan.jianshen.starter.autoconfigure.Rbac3StarterAutoConfiguration;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterAutoConfiguration;

/**
 * Unified Tianquan IAM starter auto-configuration.
 *
 * <p>Binds {@link TianquanStarterProperties} under {@code egon.tianquan} and provides unified core
 * helpers before the underlying identity and authorization starter auto-configurations run.</p>
 */
@AutoConfiguration
@AutoConfigureBefore({
        IdpStarterAutoConfiguration.class,
        Rbac3RuntimeAutoConfiguration.class,
        Rbac3StarterAutoConfiguration.class
})
@EnableConfigurationProperties(TianquanStarterProperties.class)
@ConditionalOnProperty(prefix = "egon.tianquan", name = "enabled", havingValue = "true")
public class TianquanStarterAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public TianquanScopeCompiler tianquanScopeCompiler() {
        return new TianquanScopeCompiler();
    }
}

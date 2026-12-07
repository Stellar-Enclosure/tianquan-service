package top.egon.cola.platform.tianquan.server;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ClassPathBeanDefinitionScanner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.SecurityFilterChain;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthLocalAuthorityConfiguration;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that component scanning the entire unified {@code top.egon.cola.platform.tianquan}
 * package hierarchy produces zero {@code ConflictingBeanDefinitionException} errors, has a single
 * {@link SpringBootApplication}, and assigns distinct {@link Order} values to all
 * {@link SecurityFilterChain} beans.
 */
class TianquanBeanDefinitionScanTest {

    @Test
    void scansEntireTianquanPackageWithoutConflictingBeanDefinitions() throws Exception {
        DefaultListableBeanFactory registry = new DefaultListableBeanFactory();
        registry.setAllowBeanDefinitionOverriding(false);

        ClassPathBeanDefinitionScanner scanner = new ClassPathBeanDefinitionScanner(registry);
        int scannedCount = scanner.scan("top.egon.cola.platform.tianquan");

        // All merged IdP + RBAC3 + unified Tianquan components must register cleanly
        assertThat(scannedCount).isGreaterThan(250);
        assertThat(registry.getBeanDefinitionCount()).isGreaterThanOrEqualTo(scannedCount);

        boolean hasShoubingAdmin = false;
        boolean hasJianshenAdmin = false;
        boolean hasTianquanServer = false;
        List<Class<?>> springBootApps = new ArrayList<>();
        Map<Integer, List<String>> securityChainOrders = new HashMap<>();

        for (String beanName : registry.getBeanDefinitionNames()) {
            String className = registry.getBeanDefinition(beanName).getBeanClassName();
            if (className == null) {
                continue;
            }
            if (className.startsWith("top.egon.cola.platform.tianquan.shoubing.admin.")) {
                hasShoubingAdmin = true;
            } else if (className.startsWith("top.egon.cola.platform.tianquan.jianshen.admin.")) {
                hasJianshenAdmin = true;
            } else if (className.startsWith("top.egon.cola.platform.tianquan.server.")) {
                hasTianquanServer = true;
            }
            Class<?> beanClass = Class.forName(className, false, getClass().getClassLoader());
            if (AnnotatedElementUtils.hasAnnotation(beanClass, SpringBootApplication.class)) {
                springBootApps.add(beanClass);
            }
            if (AnnotatedElementUtils.hasAnnotation(beanClass, Configuration.class)) {
                for (Method method : beanClass.getDeclaredMethods()) {
                    if (AnnotatedElementUtils.hasAnnotation(method, Bean.class)
                            && SecurityFilterChain.class.isAssignableFrom(method.getReturnType())) {
                        Order order = AnnotatedElementUtils.findMergedAnnotation(method, Order.class);
                        assertThat(order)
                                .as("SecurityFilterChain %s#%s must declare @Order", className, method.getName())
                                .isNotNull();
                        securityChainOrders
                                .computeIfAbsent(order.value(), ignored -> new ArrayList<>())
                                .add(beanClass.getSimpleName() + "#" + method.getName());
                    }
                }
            }
        }

        // All three modules are scanned in the unified context
        assertThat(hasShoubingAdmin).isTrue();
        assertThat(hasJianshenAdmin).isTrue();
        assertThat(hasTianquanServer).isTrue();

        // Single @SpringBootApplication entrypoint
        assertThat(springBootApps).containsExactly(TianquanApplication.class);

        // Every SecurityFilterChain across IdP + RBAC3 + Tianquan has a distinct @Order
        assertThat(securityChainOrders.size()).isGreaterThanOrEqualTo(10);
        securityChainOrders.forEach((order, chains) ->
                assertThat(chains)
                        .as("Multiple SecurityFilterChain beans share @Order(%d): %s", order, chains)
                        .hasSize(1));
    }

    @Test
    void wiresLocalInProcessIdentityAuthorityAsPrimaryBean() throws Exception {
        Method resolverMethod = null;
        for (Method method : OAuthLocalAuthorityConfiguration.class.getDeclaredMethods()) {
            if ("identityAuthorityClientResolver".equals(method.getName())) {
                resolverMethod = method;
                break;
            }
        }
        assertThat(resolverMethod).isNotNull();
        assertThat(AnnotatedElementUtils.hasAnnotation(resolverMethod, Bean.class)).isTrue();
        assertThat(AnnotatedElementUtils.hasAnnotation(resolverMethod, Primary.class)).isTrue();
    }
}

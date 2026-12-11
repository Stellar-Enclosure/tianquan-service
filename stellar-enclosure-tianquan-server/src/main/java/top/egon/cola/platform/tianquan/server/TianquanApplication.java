package top.egon.cola.platform.tianquan.server;

import jakarta.validation.Validator;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.MapPropertySource;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.platform.tianquan.jianshen.admin.Rbac3AdminApplication;
import top.egon.cola.platform.tianquan.jianshen.admin.bootstrap.controller.cli.PermissionBootstrapCli;
import top.egon.cola.platform.tianquan.jianshen.admin.bootstrap.controller.cli.Rbac3PlatformAdminBootstrapCli;
import top.egon.cola.platform.tianquan.jianshen.admin.config.flyway.Rbac3PersistenceMigrationCli;
import top.egon.cola.platform.tianquan.jianshen.admin.config.runtime.PermissionBootstrapCommandRunner;
import top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap.IdentityAuthorityBootstrapCli;
import top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap.PermissionIdentityBootstrapCli;
import top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap.ShoubingPersistenceMigrationCli;

/**
 * Single unified {@code @SpringBootApplication} entry point for the Tianquan IAM Server
 * combining Identity (IdP / OAuth2) and Authorization (RBAC3).
 */
@SpringBootApplication(scanBasePackages = "top.egon.cola.platform.tianquan")
@ConfigurationPropertiesScan(basePackages = {
        "top.egon.cola.platform.tianquan.server",
        "top.egon.cola.platform.tianquan.shoubing.admin",
        "top.egon.cola.platform.tianquan.jianshen.admin"
})
@EntityScan(basePackages = "top.egon.cola.platform.tianquan")
public class TianquanApplication {

    @Bean
    @Primary
    public ValidationUtils primaryValidationUtils(ObjectProvider<Validator> validatorProvider) {
        return new ValidationUtils(validatorProvider.getIfAvailable());
    }

    public static void main(String[] args) {
        if (args.length > 0 && PermissionIdentityBootstrapCli.COMMAND.equals(args[0])) {
            System.exit(PermissionIdentityBootstrapCli.run(args));
            return;
        }
        if (args.length > 0 && ShoubingPersistenceMigrationCli.COMMAND.equals(args[0])) {
            System.exit(ShoubingPersistenceMigrationCli.run(args));
            return;
        }
        if (args.length > 0 && IdentityAuthorityBootstrapCli.COMMAND.equals(args[0])) {
            System.exit(IdentityAuthorityBootstrapCli.run(args));
            return;
        }
        if (args.length > 0 && "migrate-only".equals(args[0])) {
            Rbac3PersistenceMigrationCli.run(args);
            return;
        }
        if (PermissionBootstrapCli.matches(args)) {
            int result = PermissionBootstrapCommandRunner.run(args);
            if (result != 0) {
                System.exit(result);
            }
            return;
        }
        if (args.length > 0 && args[0].startsWith("bootstrap-permission-")) {
            throw new IllegalArgumentException("Unknown permission bootstrap command");
        }
        if (args.length > 0
                && ("register-application-catalog".equals(args[0])
                || "replace-role-field-rules".equals(args[0]))) {
            throw new IllegalArgumentException(
                    "Legacy catalog commands are retired; use the permission manifest protocol");
        }
        if (Rbac3AdminApplication.isBootstrapCommand(args)) {
            SpringApplication application = new SpringApplication(TianquanApplication.class);
            application.setWebApplicationType(WebApplicationType.NONE);
            application.setAdditionalProfiles("rbac3-platform-bootstrap");
            application.addInitializers(context -> context.getEnvironment()
                    .getPropertySources()
                    .addFirst(new MapPropertySource(
                            "rbac3BootstrapRuntime",
                            Rbac3AdminApplication.bootstrapRuntimeProperties())));
            try (var context = application.run(args)) {
                context.getBean(Rbac3PlatformAdminBootstrapCli.class).run(args);
            }
            return;
        }
        SpringApplication.run(TianquanApplication.class, args);
    }
}

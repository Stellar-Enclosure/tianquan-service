package top.egon.cola.platform.tianquan.server.config;

import org.flywaydb.core.Flyway;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

/**
 * Dual-schema Flyway configuration running independent {@code idp} and {@code rbac3} migration
 * histories on the shared HikariCP {@link DataSource}.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnBean(DataSource.class)
@ConditionalOnProperty(prefix = "egon.tianquan.flyway", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(TianquanFlywayProperties.class)
public class TianquanFlywayConfiguration {

    @Bean(name = "idpFlyway")
    public Flyway idpFlyway(DataSource dataSource, TianquanFlywayProperties properties) {
        return Flyway.configure()
                .dataSource(dataSource)
                .schemas(properties.getIdpSchema())
                .defaultSchema(properties.getIdpSchema())
                .createSchemas(true)
                .table(properties.getIdpHistoryTable())
                .locations(properties.getIdpLocation())
                .baselineOnMigrate(properties.isBaselineOnMigrate())
                .load();
    }

    @Bean(name = "rbac3Flyway")
    public Flyway rbac3Flyway(DataSource dataSource, TianquanFlywayProperties properties) {
        return Flyway.configure()
                .dataSource(dataSource)
                .schemas(properties.getRbac3Schema())
                .defaultSchema(properties.getRbac3Schema())
                .createSchemas(true)
                .table(properties.getRbac3HistoryTable())
                .locations(properties.getRbac3Location())
                .baselineOnMigrate(properties.isBaselineOnMigrate())
                .load();
    }

    @Bean
    @ConditionalOnProperty(
            prefix = "egon.tianquan.flyway",
            name = "migrate-on-startup",
            havingValue = "true",
            matchIfMissing = true
    )
    public SmartInitializingSingleton tianquanFlywayMigrator(
            @Qualifier("idpFlyway") Flyway idpFlyway,
            @Qualifier("rbac3Flyway") Flyway rbac3Flyway
    ) {
        return () -> {
            idpFlyway.migrate();
            rbac3Flyway.migrate();
        };
    }
}

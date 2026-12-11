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
 * Flyway auto-migration configuration for the unified Tianquan server.
 * <ul>
 *     <li>Unified single-script migration ({@code db/migration/tianquan/V1__init_tianquan.sql}):
 *     enabled by default so starting the service automatically creates all {@code tq_*} tables
 *     and seeds built-in tenants, applications, resource catalogs, and roles.</li>
 *     <li>Legacy dual-schema migration ({@code idp} + {@code rbac3}): optional, controlled by
 *     {@code egon.tianquan.flyway.enabled=true}.</li>
 * </ul>
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnBean(DataSource.class)
@EnableConfigurationProperties(TianquanFlywayProperties.class)
public class TianquanFlywayConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(
            prefix = "egon.tianquan.flyway",
            name = "unified-enabled",
            havingValue = "true",
            matchIfMissing = true
    )
    static class UnifiedTianquanFlywayConfiguration {

        @Bean(name = "tianquanUnifiedFlyway")
        public Flyway tianquanUnifiedFlyway(DataSource dataSource, TianquanFlywayProperties properties) {
            return Flyway.configure()
                    .dataSource(dataSource)
                    .schemas(properties.getUnifiedSchema())
                    .defaultSchema(properties.getUnifiedSchema())
                    .createSchemas(true)
                    .table(properties.getUnifiedHistoryTable())
                    .locations(properties.getUnifiedLocation())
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
        public SmartInitializingSingleton tianquanUnifiedFlywayMigrator(
                @Qualifier("tianquanUnifiedFlyway") Flyway tianquanUnifiedFlyway
        ) {
            return tianquanUnifiedFlyway::migrate;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "egon.tianquan.flyway", name = "enabled", havingValue = "true")
    static class LegacyDualSchemaFlywayConfiguration {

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
}

package top.egon.cola.platform.tianquan.infrastructure.config;

import org.flywaydb.core.Flyway;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import javax.sql.DataSource;

/**
 * Automatically executes the single unified {@code db/migration/tianquan/V1__init_tianquan.sql}
 * script on startup to create all {@code tq_*} tables and pre-seed tenants, apps, catalogs, and roles.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "tianquan.flyway", name = "enabled", havingValue = "true", matchIfMissing = true)
public class TianquanFlywayConfiguration {

    @Bean(name = "tianquanFlyway", initMethod = "migrate")
    public Flyway tianquanFlyway(
            DataSource dataSource,
            @Value("${tianquan.flyway.schema:public}") String schema,
            @Value("${tianquan.flyway.location:classpath:db/migration/tianquan}") String location
    ) {
        return Flyway.configure()
                .dataSource(dataSource)
                .schemas(schema)
                .defaultSchema(schema)
                .createSchemas(true)
                .table("flyway_schema_history_tianquan")
                .locations(location)
                .baselineOnMigrate(true)
                .load();
    }
}

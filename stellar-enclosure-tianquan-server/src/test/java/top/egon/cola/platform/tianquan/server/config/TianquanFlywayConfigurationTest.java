package top.egon.cola.platform.tianquan.server.config;

import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.ResultSet;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class TianquanFlywayConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(H2DataSourceConfig.class, TianquanFlywayConfiguration.class);

    @Test
    void migratesIdpAndRbac3SchemasWithDedicatedHistoryTablesWhenEnabled() {
        contextRunner
                .withPropertyValues(
                        "egon.tianquan.flyway.enabled=true",
                        "egon.tianquan.flyway.idp-location=classpath:db/migration-h2/idp",
                        "egon.tianquan.flyway.rbac3-location=classpath:db/migration-h2/rbac3"
                )
                .run(context -> {
                    assertThat(context).hasBean("idpFlyway");
                    assertThat(context).hasBean("rbac3Flyway");

                    Flyway idpFlyway = context.getBean("idpFlyway", Flyway.class);
                    Flyway rbac3Flyway = context.getBean("rbac3Flyway", Flyway.class);

                    assertThat(idpFlyway.getConfiguration().getSchemas()).containsExactly("idp");
                    assertThat(idpFlyway.getConfiguration().getTable()).isEqualTo("flyway_schema_history_idp");
                    assertThat(rbac3Flyway.getConfiguration().getSchemas()).containsExactly("rbac3");
                    assertThat(rbac3Flyway.getConfiguration().getTable()).isEqualTo("flyway_schema_history_rbac3");

                    assertThat(idpFlyway.info().current().getVersion().getVersion()).isEqualTo("1");
                    assertThat(rbac3Flyway.info().current().getVersion().getVersion()).isEqualTo("1");

                    DataSource ds = context.getBean(DataSource.class);
                    try (Connection conn = ds.getConnection()) {
                        try (ResultSet rs = conn.createStatement().executeQuery(
                                "SELECT COUNT(*) FROM \"idp\".\"flyway_schema_history_idp\" WHERE \"version\" = '1'")) {
                            assertThat(rs.next()).isTrue();
                            assertThat(rs.getInt(1)).isEqualTo(1);
                        }
                        try (ResultSet rs = conn.createStatement().executeQuery(
                                "SELECT COUNT(*) FROM \"rbac3\".\"flyway_schema_history_rbac3\" WHERE \"version\" = '1'")) {
                            assertThat(rs.next()).isTrue();
                            assertThat(rs.getInt(1)).isEqualTo(1);
                        }
                        try (ResultSet rs = conn.createStatement().executeQuery(
                                "SELECT COUNT(*) FROM \"idp\".\"idp_schema_metadata\"")) {
                            assertThat(rs.next()).isTrue();
                        }
                        try (ResultSet rs = conn.createStatement().executeQuery(
                                "SELECT COUNT(*) FROM \"rbac3\".\"rbac3_schema_metadata\"")) {
                            assertThat(rs.next()).isTrue();
                        }
                    }
                });
    }

    @Test
    void bundlesAllProductionPostgresqlMigrationsForIdpAndRbac3() throws Exception {
        PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
        var idpFlywaySql = resolver.getResources("classpath*:db/migration/idp/*.sql");
        var idpEgonMpSql = resolver.getResources("classpath*:db/egon-mp/*.sql");
        var rbac3FlywaySql = resolver.getResources("classpath*:db/migration/rbac3/*.sql");
        var rbac3EgonIamSql = resolver.getResources("classpath*:db/egon-jianshen-iam/*.sql");

        assertThat(idpFlywaySql).hasSize(6);
        assertThat(idpEgonMpSql).hasSize(12);
        assertThat(idpFlywaySql.length + idpEgonMpSql.length).isEqualTo(18);

        assertThat(rbac3FlywaySql).hasSize(19);
        assertThat(rbac3EgonIamSql).hasSize(2);
        assertThat(rbac3FlywaySql.length + rbac3EgonIamSql.length).isEqualTo(21);
    }

    @Test
    void doesNotConfigureFlywayBeansWhenDisabled() {
        contextRunner
                .withPropertyValues("egon.tianquan.flyway.enabled=false")
                .run(context -> {
                    assertThat(context).doesNotHaveBean("idpFlyway");
                    assertThat(context).doesNotHaveBean("rbac3Flyway");
                });
    }

    @Configuration(proxyBeanMethods = false)
    static class H2DataSourceConfig {
        @Bean
        DataSource dataSource() {
            DriverManagerDataSource ds = new DriverManagerDataSource();
            ds.setDriverClassName("org.h2.Driver");
            ds.setUrl("jdbc:h2:mem:tianquan_" + UUID.randomUUID().toString().replace("-", "")
                    + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
            ds.setUsername("sa");
            ds.setPassword("");
            return ds;
        }
    }
}

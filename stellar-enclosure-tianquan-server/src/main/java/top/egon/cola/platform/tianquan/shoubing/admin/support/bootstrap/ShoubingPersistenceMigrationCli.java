package top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validation;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.component.common.mybatis.ddl.EgonColaDdlManifestBO;
import top.egon.cola.component.common.mybatis.ddl.EgonColaPostgreDdlRunner;
import top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator;
import top.egon.cola.component.outbox.autoconfigure.OutboxMpStorageProperties;
import top.egon.cola.component.outbox.migration.OutboxManagedDdlInitializer;
import top.egon.cola.component.outbox.persistence.OutboxSchemaMetadataValidator;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthManagedDdlComponent;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthStateSchemaValidator;

/** Executes the existing schema owners once without starting any application context or worker. */
public final class ShoubingPersistenceMigrationCli {
    public static final String COMMAND = "migrate-only";
    private static final String UPGRADE_FLAG = "--upgrade-tenant-ingress-owner";
    private static final Duration LOCK_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration STATEMENT_TIMEOUT = Duration.ofSeconds(300);

    private ShoubingPersistenceMigrationCli() { }

    public static int run(String[] args) {
        try {
            boolean upgrade = args.length == 4 && UPGRADE_FLAG.equals(args[3]);
            if ((args.length != 3 && !upgrade) || !COMMAND.equals(args[0]) || !"--connection-file".equals(args[1])) {
                throw PermissionBootstrapFiles.rejected();
            }
            Path file = PermissionBootstrapFiles.path(args[2]);
            var mapper = PermissionIdentityBootstrapCli.mapper();
            var input = mapper.readValue(PermissionBootstrapFiles.read(file, 16384),
                    PermissionIdentityBootstrapCommand.Connection.class);
            PermissionIdentityBootstrapCli.validateConnection(input);
            var physical = PermissionIdentityBootstrapCli.guardedDataSource(input);
            var flyway = Flyway.configure().dataSource(physical).locations("classpath:db/migration/idp")
                    .defaultSchema("public").schemas("public").validateMigrationNaming(true).load();
            if (upgrade) {
                flyway.validate();
            } else {
                flyway.migrate();
                try (var connection = physical.getConnection(); var statement = connection.createStatement()) {
                    statement.execute("CREATE SCHEMA IF NOT EXISTS tianquan_oauth");
                    statement.execute("CREATE SCHEMA IF NOT EXISTS egon_outbox");
                }
            }
            var properties = EgonColaShardingProperties.builder().mode(EgonColaShardingProperties.ModeEnum.SHARDING)
                    .configStyle(EgonColaShardingProperties.ConfigStyleEnum.NATIVE)
                    .nativeRulesResource("classpath:oauth-sharding-native.yml")
                    .dataSources(List.of(new EgonColaShardingProperties.PhysicalDataSourceProperties(
                            "oauth_primary", "oauth_primary", EgonColaShardingProperties.DataSourceRoleEnum.PRIMARY,
                            "org.postgresql.Driver", input.jdbcUrl(), input.username(), ""))).build();
            byte[] yaml;
            try (var source = new ClassPathResource("oauth-sharding-native.yml").getInputStream()) {
                yaml = source.readAllBytes();
            }
            try (var factory = Validation.buildDefaultValidatorFactory()) {
                var validation = new ValidationUtils(factory.getValidator());
                var topology = new EgonColaShardingTopologyValidator(validation);
                var runner = new EgonColaPostgreDdlRunner(validation, new PathMatchingResourcePatternResolver(),
                        Clock.systemUTC(), LOCK_TIMEOUT, STATEMENT_TIMEOUT);
                if (upgrade) {
                    upgradeIngress(physical, properties, yaml, mapper, validation, topology, runner);
                } else {
                    var sources = Map.of("oauth_primary", physical);
                    new OAuthManagedDdlComponent(runner, topology, properties, mapper, new OAuthStateSchemaValidator())
                            .initialize(sources, yaml);
                    new OutboxManagedDdlInitializer(runner, topology, validation, properties,
                            OutboxMpStorageProperties.builder().autoInitializeDdl(true).build(), mapper)
                            .initialize(sources, yaml);
                }
            }
            System.out.println("SHOUBING_MIGRATION_COMPLETED");
            return 0;
        } catch (ShoubingTenantIngressTopologyUpgrade.UpgradeFailureException failure) {
            System.err.println("SHOUBING_MIGRATION_FAILED: " + failure.getMessage());
            return 1;
        } catch (Exception failure) {
            System.err.println("SHOUBING_MIGRATION_FAILED: inspect the protected input and schema owner histories");
            return 1;
        }
    }

    private static void upgradeIngress(DataSource primary, EgonColaShardingProperties properties, byte[] yaml,
            ObjectMapper mapper, ValidationUtils validation, EgonColaShardingTopologyValidator validator,
            EgonColaPostgreDdlRunner runner) throws IOException {
        var current = validator.validate(properties, yaml);
        var storage = OutboxMpStorageProperties.builder().autoInitializeDdl(false).build();
        var ownerManifest = manifest(mapper, ShoubingTenantIngressTopologyUpgrade.OWNER_MANIFEST);
        var outboxManifest = manifest(mapper, storage.getManifestResource());
        var oauth = new OAuthStateSchemaValidator();
        new ShoubingTenantIngressTopologyUpgrade(primary, runner, ownerManifest, outboxManifest, LOCK_TIMEOUT,
                STATEMENT_TIMEOUT, topology -> {
                    oauth.validate(primary);
                    var outbox = new OutboxManagedDdlInitializer(runner, validator, validation, properties, storage, mapper);
                    outbox.initialize(Map.of(ShoubingTenantIngressTopologyUpgrade.PRIMARY, primary), topology.yaml());
                    new OutboxSchemaMetadataValidator(outbox, topology.fingerprint(), storage, mapper, validation).validate();
                }).upgrade(properties, validator, current);
    }

    private static EgonColaDdlManifestBO manifest(ObjectMapper mapper, String resource) throws IOException {
        try (var source = new ClassPathResource(resource).getInputStream()) {
            return mapper.readValue(source, EgonColaDdlManifestBO.class);
        }
    }
}

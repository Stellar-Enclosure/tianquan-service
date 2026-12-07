package top.egon.cola.platform.tianquan.jianshen.admin.config.flyway;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Validation;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.http.converter.json.Jackson2ObjectMapperBuilder;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.component.common.mybatis.ddl.EgonColaPostgreDdlRunner;
import top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties;
import top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties.PhysicalDataSourceProperties;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaPhysicalDataSourceFactory;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator;
import top.egon.cola.component.outbox.autoconfigure.OutboxMpStorageProperties;
import top.egon.cola.component.outbox.migration.OutboxManagedDdlInitializer;
import top.egon.cola.component.outbox.persistence.OutboxSchemaMetadataValidator;

import java.io.IOException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** One-shot migration of the physical RBAC primary and its managed Outbox without starting the application. */
@Slf4j
public final class Rbac3PersistenceMigrationCli {

    private static final String PRIMARY = "rbac_primary";
    private static final String NATIVE_RESOURCE = "rbac-sharding-native.yml";

    private Rbac3PersistenceMigrationCli() {
    }

    public static void run(String[] args) {
        requireInvocation(args);
        EgonColaShardingProperties sharding = configuration(new StandardEnvironment());
        try (var validators = Validation.buildDefaultValidatorFactory()) {
            ValidationUtils validation = new ValidationUtils(validators.getValidator());
            validation.validate(sharding);
            byte[] yaml;
            try (var input = new ClassPathResource(NATIVE_RESOURCE).getInputStream()) {
                yaml = input.readAllBytes();
            }
            var topologyValidator = new EgonColaShardingTopologyValidator(validation);
            var topology = topologyValidator.validate(sharding, yaml);
            var storage = OutboxMpStorageProperties.builder().autoInitializeDdl(true).build();
            validation.validate(storage);
            ObjectMapper mapper = Jackson2ObjectMapperBuilder.json().build();
            var ddl = new EgonColaPostgreDdlRunner(validation, new PathMatchingResourcePatternResolver(),
                    Clock.systemUTC(), Duration.ofSeconds(30), Duration.ofSeconds(300));
            var outbox = new OutboxManagedDdlInitializer(ddl, topologyValidator, validation, sharding, storage, mapper);
            var factory = new EgonColaPhysicalDataSourceFactory();
            var sources = factory.create(sharding);
            try {
                var primary = Rbac3FlywayConfiguration.rbacPrimary(sources, sharding);
                Rbac3FlywayConfiguration.buildRbac3Flyway(primary).migrate();
                new JianshenIamManagedDdlInitializer(ddl, mapper, topologyValidator).prepare(primary, sharding, yaml, true);
                outbox.initialize(sources, yaml);
                new OutboxSchemaMetadataValidator(outbox, topology.fingerprint(), storage, mapper, validation).validate();
                log.info("Jianshen persistence migration completed: routeFingerprint={}", topology.fingerprint());
            } finally {
                factory.close(sources.values());
            }
        } catch (IOException failure) {
            throw new IllegalStateException("JIANSHEN_MIGRATION_RESOURCE_UNAVAILABLE", failure);
        }
    }

    static void requireInvocation(String[] args) {
        if (args == null || args.length != 1 || !"migrate-only".equals(args[0])) {
            throw new IllegalArgumentException("USAGE: migrate-only");
        }
    }

    static EgonColaShardingProperties configuration(Environment environment) {
        String jdbcUrl = environment.getRequiredProperty("TIANQUAN_JIANSHEN_POSTGRES_URL");
        requireVerifiedTls(jdbcUrl);
        String username = environment.getRequiredProperty("TIANQUAN_JIANSHEN_POSTGRES_USER");
        String password = environment.getRequiredProperty("TIANQUAN_JIANSHEN_POSTGRES_PASSWORD");
        return EgonColaShardingProperties.builder()
                .mode(EgonColaShardingProperties.ModeEnum.SHARDING)
                .configStyle(EgonColaShardingProperties.ConfigStyleEnum.NATIVE)
                .nativeRulesResource("classpath:" + NATIVE_RESOURCE)
                .dataSources(List.of(new PhysicalDataSourceProperties(PRIMARY, PRIMARY,
                        EgonColaShardingProperties.DataSourceRoleEnum.PRIMARY,
                        "org.postgresql.Driver", jdbcUrl, username, password)))
                .build();
    }

    static void requireVerifiedTls(String jdbcUrl) {
        try {
            if (!jdbcUrl.startsWith("jdbc:postgresql://")) {
                throw new IllegalArgumentException();
            }
            URI address = URI.create(jdbcUrl.substring("jdbc:".length()));
            if (address.getHost() == null || address.getUserInfo() != null || address.getFragment() != null
                    || address.getPath() == null || !address.getPath().matches("/[a-zA-Z_][a-zA-Z0-9_]*")) {
                throw new IllegalArgumentException();
            }
            Map<String, String> options = new LinkedHashMap<>();
            for (String option : address.getRawQuery().split("&")) {
                String[] pair = option.split("=", 2);
                if (pair.length != 2 || options.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                        URLDecoder.decode(pair[1], StandardCharsets.UTF_8)) != null) {
                    throw new IllegalArgumentException();
                }
            }
            Set<String> allowedOptions = Set.of("sslmode", "sslrootcert", "connectTimeout", "socketTimeout",
                    "currentSchema", "ApplicationName");
            if (!"verify-full".equals(options.get("sslmode")) || !allowedOptions.containsAll(options.keySet())) {
                throw new IllegalArgumentException();
            }
            Path certificate = Path.of(options.get("sslrootcert"));
            if (!certificate.isAbsolute() || !Files.isRegularFile(certificate) || !Files.isReadable(certificate)) {
                throw new IllegalArgumentException();
            }
        } catch (IllegalArgumentException | NullPointerException failure) {
            throw new IllegalArgumentException("JIANSHEN_MIGRATION_VERIFY_FULL_TLS_REQUIRED");
        }
    }
}

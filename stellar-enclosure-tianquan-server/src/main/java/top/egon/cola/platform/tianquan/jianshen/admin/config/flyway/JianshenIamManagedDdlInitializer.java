package top.egon.cola.platform.tianquan.jianshen.admin.config.flyway;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import top.egon.cola.component.common.mybatis.ddl.EgonColaDdlManifestBO;
import top.egon.cola.component.common.mybatis.ddl.EgonColaDdlTargetBO;
import top.egon.cola.component.common.mybatis.ddl.EgonColaPostgreDdlRunner;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator;

import javax.sql.DataSource;
import java.io.IOException;
import java.sql.SQLException;
import java.util.List;

@Slf4j
@Component("jianshenIamManagedDdlInitializer")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public final class JianshenIamManagedDdlInitializer {
    static final String MANIFEST = "db/egon-jianshen-iam/manifest.json";
    private static final String SCHEMA = "jianshen_iam";
    private static final long SCHEMA_LOCK = 0x4a49414e5348414dL;

    @Qualifier("egonColaPostgreDdlRunner")
    private final EgonColaPostgreDdlRunner runner;
    @Qualifier("outboxStateMachineObjectMapper")
    private final ObjectMapper mapper;
    @Qualifier("egonColaShardingTopologyValidator")
    private final EgonColaShardingTopologyValidator topologyValidator;

    void prepare(DataSource primary, top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties sharding,
                 byte[] yaml, boolean migrate) {
        String fingerprint = topologyValidator.validate(sharding, yaml).fingerprint();
        EgonColaDdlManifestBO manifest = manifest(mapper);
        if (migrate) {
            ensureSchema(primary);
            runner.run(List.of(new EgonColaDdlTargetBO("rbac_primary", SCHEMA,
                    EgonColaDdlTargetBO.RoleEnum.MASTER_DATA, primary, manifest, fingerprint)));
        }
        validate(primary, fingerprint, manifest, !migrate);
        log.debug("Jianshen IAM managed DDL verified");
    }

    public static void validate(DataSource primary, String fingerprint, ObjectMapper mapper) {
        validate(primary, fingerprint, manifest(mapper), false);
    }

    private static EgonColaDdlManifestBO manifest(ObjectMapper mapper) {
        try (var input = new ClassPathResource(MANIFEST).getInputStream()) {
            var manifest = mapper.readValue(input, EgonColaDdlManifestBO.class);
            if (!"web".equals(manifest.family())) {
                throw new IllegalStateException("JIANSHEN_IAM_MANIFEST_FAMILY_INVALID");
            }
            return manifest;
        } catch (IOException error) {
            throw new IllegalStateException("JIANSHEN_IAM_MANIFEST_UNAVAILABLE", error);
        }
    }

    private static void ensureSchema(DataSource primary) {
        try (var connection = primary.getConnection()) {
            connection.setAutoCommit(false);
            try (var lock = connection.prepareStatement("select pg_advisory_xact_lock(?)");
                 var ddl = connection.createStatement()) {
                lock.setLong(1, SCHEMA_LOCK);
                lock.setQueryTimeout(30);
                lock.execute();
                ddl.setQueryTimeout(30);
                ddl.execute("create schema if not exists jianshen_iam");
                connection.commit();
            } catch (SQLException error) {
                connection.rollback();
                throw error;
            }
        } catch (SQLException error) {
            throw new IllegalStateException("JIANSHEN_IAM_SCHEMA_SETUP_FAILED", error);
        }
    }

    private static void validate(DataSource primary, String fingerprint, EgonColaDdlManifestBO manifest, boolean allowLegacyRouteFingerprint) {
        try (var connection = primary.getConnection(); var statement = connection.createStatement()) {
            statement.setQueryTimeout(30);
            try (var rows = statement.executeQuery("""
                    select version, script, checksum, route_fingerprint, tenant_id, type
                    from jianshen_iam.ddl_history order by version
                    """)) {
                for (var entry : manifest.scripts()) {
                    if (!rows.next() || !entry.version().equals(rows.getString(1)) || !entry.path().equals(rows.getString(2))
                            || !entry.sha256().equals(rows.getString(3))
                            || (!fingerprint.equals(rows.getString(4))
                                    && !(allowLegacyRouteFingerprint && rows.getString(4) != null && !rows.getString(4).isBlank()))
                            || rows.getLong(5) != 0 || !"SQL".equals(rows.getString(6))) {
                        throw new IllegalStateException("JIANSHEN_IAM_DDL_HISTORY_MISMATCH");
                    }
                }
                if (rows.next()) {
                    throw new IllegalStateException("JIANSHEN_IAM_DDL_HISTORY_MISMATCH");
                }
            }
        } catch (SQLException error) {
            throw new IllegalStateException("JIANSHEN_IAM_SCHEMA_NOT_READY", error);
        }
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;
import javax.sql.DataSource;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.shardingsphere.driver.yaml.YamlJDBCConfiguration;
import org.apache.shardingsphere.infra.util.yaml.YamlEngine;
import org.apache.shardingsphere.single.yaml.config.YamlSingleRuleConfiguration;
import top.egon.cola.component.common.mybatis.ddl.EgonColaDdlManifestBO;
import top.egon.cola.component.common.mybatis.ddl.EgonColaDdlTargetBO;
import top.egon.cola.component.common.mybatis.ddl.EgonColaPostgreDdlRunner;
import top.egon.cola.component.common.mybatis.routing.EgonColaPhysicalTargetBO;
import top.egon.cola.component.common.mybatis.routing.EgonColaRoutingProfileBO.TableKindEnum;
import top.egon.cola.component.common.mybatis.sharding.EgonColaShardingProperties;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator;
import top.egon.cola.component.common.mybatis.sharding.bootstrap.EgonColaShardingTopologyValidator.TopologyBO;
import top.egon.cola.component.common.mybatis.sharding.strategy.EgonColaShardingStrategyNodes;

/** Offline, additive upgrade of one guarded physical PRIMARY and both of its managed histories. */
@Slf4j
@RequiredArgsConstructor
final class ShoubingTenantIngressTopologyUpgrade {
    static final String PRIMARY = "oauth_primary";
    static final String OWNER_SCHEMA = "tianquan_oauth";
    static final String OUTBOX_SCHEMA = "egon_outbox";
    static final String OWNER_MANIFEST = "db/egon-mp/repository-manifest.json";
    private static final List<String> TABLES = List.of("oauth_ingress_identity_binding", "oauth_ingress_identity_operation");
    private static final String TAIL = "20261202_001";
    private static final String TAIL_PATH = "db/egon-mp/V20261202_001__tenant_ingress_identity_provision.sql";
    private static final String TAIL_CHECKSUM = "882478eb5c012362b9502cf321239413cfce5f75a623ed2eb641cb954197cc87";

    private final DataSource primary;
    private final EgonColaPostgreDdlRunner runner;
    private final EgonColaDdlManifestBO ownerManifest;
    private final EgonColaDdlManifestBO outboxManifest;
    private final Duration lockTimeout;
    private final Duration statementTimeout;
    private final Consumer<TopologyBO> schemaReadiness;

    void upgrade(EgonColaShardingProperties properties, EgonColaShardingTopologyValidator validator, TopologyBO current) {
        TopologyBO previous = previousTopology(properties, validator, current);
        var fingerprints = new FingerprintsBO(previous.fingerprint(), current.fingerprint());
        validateManifests();
        if (inspect(fingerprints) == HistoryStateEnum.PREVIOUS) {
            // Keep both histories on the old fingerprint until the two-schema promotion.
            try {
                runner.run(List.of(new EgonColaDdlTargetBO(PRIMARY, OWNER_SCHEMA,
                        EgonColaDdlTargetBO.RoleEnum.MASTER_DATA, primary, ownerManifest, fingerprints.previous())));
            } catch (RuntimeException failure) {
                // Another approved invocation may have installed the script and promoted both histories.
                HistoryStateEnum confirmed;
                try {
                    confirmed = inspect(fingerprints);
                } catch (RuntimeException confirmationFailure) {
                    failure.addSuppressed(confirmationFailure);
                    throw failure;
                }
                if (confirmed != HistoryStateEnum.CURRENT) {
                    throw failure;
                }
            }
        }
        promote(fingerprints, previous);
        schemaReadiness.accept(current);
        log.info("Shoubing tenant ingress topology upgrade completed: routeFingerprint={}", fingerprints.current());
    }

    private void validateManifests() {
        var tail = ownerManifest.scripts().getLast();
        if (!"tianquan-oauth".equals(ownerManifest.family()) || !"component-outbox".equals(outboxManifest.family())
                || ownerManifest.scripts().size() < 2 || !TAIL.equals(tail.version())
                || !TAIL_PATH.equals(tail.path()) || !TAIL_CHECKSUM.equals(tail.sha256())
                || !"20261122_001".equals(ownerManifest.freshBaselineVersion())
                || !"20261129_001".equals(ownerManifest.scripts().get(ownerManifest.scripts().size() - 2).version())
                || lockTimeout.isZero() || lockTimeout.isNegative()
                || statementTimeout.isZero() || statementTimeout.isNegative()) {
            throw rejected("SHOUBING_INGRESS_UPGRADE_MANIFEST_MISMATCH");
        }
    }

    private static TopologyBO previousTopology(EgonColaShardingProperties properties,
                                               EgonColaShardingTopologyValidator validator, TopologyBO topology) {
        var rules = YamlEngine.unmarshal(new String(topology.yaml(), StandardCharsets.UTF_8), YamlJDBCConfiguration.class);
        if (properties.getMode() != EgonColaShardingProperties.ModeEnum.SHARDING
                || properties.getConfigStyle() != EgonColaShardingProperties.ConfigStyleEnum.NATIVE
                || !"LOCAL".equals(rules.getTransaction().getDefaultType())
                || !Map.of(PRIMARY, "public").equals(topology.schemas())
                || !topology.broadcastTables().isEmpty()
                || !topology.fingerprint().equals(EgonColaShardingTopologyValidator.fingerprint(
                    topology.profiles(), topology.schemas()))) {
            throw rejected("SHOUBING_INGRESS_UPGRADE_TOPOLOGY_MISMATCH");
        }
        var previousProfiles = new TreeMap<>(topology.profiles());
        var excludedAddresses = TABLES.stream().map(table -> PRIMARY + "." + OWNER_SCHEMA + "." + table).toList();
        for (String table : TABLES) {
            var expected = EgonColaShardingStrategyNodes.simple(table, TableKindEnum.SINGLE,
                    List.of(new EgonColaPhysicalTargetBO(PRIMARY, OWNER_SCHEMA, table)));
            if (!expected.equals(previousProfiles.remove(table))) {
                throw rejected("SHOUBING_INGRESS_UPGRADE_TOPOLOGY_MISMATCH");
            }
        }
        for (var rule : rules.getRules()) {
            if (rule instanceof YamlSingleRuleConfiguration single && single.getTables() != null) {
                single.setTables(single.getTables().stream().filter(table -> !excludedAddresses.contains(table)).toList());
            }
        }
        var previous = validator.validate(properties, YamlEngine.marshal(rules).getBytes(StandardCharsets.UTF_8));
        if (!previousProfiles.equals(previous.profiles()) || !topology.schemas().equals(previous.schemas())
                || !topology.broadcastTables().equals(previous.broadcastTables())
                || previous.fingerprint().equals(topology.fingerprint())) {
            throw rejected("SHOUBING_INGRESS_UPGRADE_TOPOLOGY_MISMATCH");
        }
        return previous;
    }

    private HistoryStateEnum inspect(FingerprintsBO fingerprints) {
        try (Connection connection = primary.getConnection()) {
            beginAndLock(connection);
            try {
                return readState(connection, fingerprints).state();
            } finally {
                connection.rollback();
            }
        } catch (SQLException failure) {
            throw new UpgradeFailureException("SHOUBING_INGRESS_UPGRADE_HISTORY_UNAVAILABLE", failure);
        }
    }

    private void promote(FingerprintsBO fingerprints, TopologyBO previous) {
        boolean committing = false;
        try (Connection connection = primary.getConnection()) {
            beginAndLock(connection);
            try {
                var history = readState(connection, fingerprints);
                if (history.state() == HistoryStateEnum.CURRENT) {
                    connection.rollback();
                    return;
                }
                if (history.state() == HistoryStateEnum.PREVIOUS) {
                    throw rejected("SHOUBING_INGRESS_UPGRADE_TAIL_MISSING");
                }
                // Existing validators own their read-only connections. Under both DDL locks the
                // installed OAuth shape is current, and the complete Outbox history is still previous.
                schemaReadiness.accept(previous);
                updateHistory(connection, OWNER_SCHEMA, history.owner().previousCount(), fingerprints);
                updateHistory(connection, OUTBOX_SCHEMA, history.outbox().previousCount(), fingerprints);
                if (readState(connection, fingerprints).state() != HistoryStateEnum.CURRENT) {
                    throw rejected("SHOUBING_INGRESS_UPGRADE_HISTORY_CAS_FAILED");
                }
                committing = true;
                connection.commit();
            } catch (SQLException | RuntimeException failure) {
                rollback(connection, failure);
                throw failure;
            }
        } catch (SQLException failure) {
            if (!committing) {
                throw new UpgradeFailureException("SHOUBING_INGRESS_UPGRADE_PROMOTION_FAILED", failure);
            }
            if (!confirmCommit(fingerprints, failure)) {
                throw new UpgradeFailureException("SHOUBING_INGRESS_UPGRADE_COMMIT_UNKNOWN", failure);
            }
        }
    }

    private boolean confirmCommit(FingerprintsBO fingerprints, SQLException original) {
        try (Connection connection = primary.getConnection()) {
            beginAndLock(connection);
            try {
                return readState(connection, fingerprints).state() == HistoryStateEnum.CURRENT;
            } finally {
                connection.rollback();
            }
        } catch (SQLException | RuntimeException failure) {
            original.addSuppressed(failure);
            return false;
        }
    }

    private void beginAndLock(Connection connection) throws SQLException {
        if (!connection.getAutoCommit()) {
            throw rejected("SHOUBING_INGRESS_UPGRADE_REQUIRES_OWN_CONNECTION");
        }
        connection.setTransactionIsolation(Connection.TRANSACTION_READ_COMMITTED);
        connection.setAutoCommit(false);
        try (var settings = connection.prepareStatement(
                "select pg_catalog.set_config('lock_timeout', ?, true), pg_catalog.set_config('statement_timeout', ?, true)")) {
            settings.setString(1, lockTimeout.toMillis() + "ms");
            settings.setString(2, statementTimeout.toMillis() + "ms");
            settings.execute();
        }
        try (var lock = connection.prepareStatement("select pg_catalog.pg_advisory_xact_lock(?)")) {
            // Same per-schema lock namespace as EgonColaPostgreDdlRunner.
            for (String schema : List.of(OUTBOX_SCHEMA, OWNER_SCHEMA)) {
                lock.setLong(1, lockKey(schema));
                lock.execute();
            }
        }
        try (var statement = connection.prepareStatement("select pg_catalog.pg_is_in_recovery()");
             var row = statement.executeQuery()) {
            if (!row.next() || row.getBoolean(1)) {
                throw rejected("SHOUBING_INGRESS_UPGRADE_PRIMARY_REQUIRED");
            }
        }
    }

    private HistoryPairBO readState(Connection connection, FingerprintsBO fingerprints) throws SQLException {
        var owner = readHistory(connection, OWNER_SCHEMA, ownerManifest, fingerprints);
        var outbox = readHistory(connection, OUTBOX_SCHEMA, outboxManifest, fingerprints);
        if (!outbox.complete()) {
            throw historyMismatch();
        }
        requireIngressTables(connection, owner.complete());
        HistoryStateEnum state = switch (owner) {
            case HistoryBO h when h.complete() && h.allCurrent() && outbox.allCurrent() -> HistoryStateEnum.CURRENT;
            case HistoryBO h when !h.complete() && h.allPrevious() && outbox.allPrevious() -> HistoryStateEnum.PREVIOUS;
            case HistoryBO h when h.complete() && h.allPrevious() && outbox.allPrevious() -> HistoryStateEnum.STAGED;
            case HistoryBO h when h.complete() && h.onlyCurrentTail() && outbox.allPrevious() -> HistoryStateEnum.COMPATIBILITY_TAIL;
            default -> throw historyMismatch();
        };
        return new HistoryPairBO(state, owner, outbox);
    }

    private static HistoryBO readHistory(Connection connection, String schema, EgonColaDdlManifestBO manifest,
                                         FingerprintsBO fingerprints) throws SQLException {
        int index = -1;
        int installed = 0;
        int previous = 0;
        boolean lastCurrent = false;
        try (var statement = connection.prepareStatement("select script,type,version,checksum,route_fingerprint,tenant_id from "
                + schema + ".ddl_history order by version");
             var rows = statement.executeQuery()) {
            while (rows.next()) {
                if (index == -1) {
                    index = manifest.startingIndex(rows.getString(3));
                }
                if (index >= manifest.scripts().size()) {
                    throw historyMismatch();
                }
                var script = manifest.scripts().get(index++);
                if (!script.path().equals(rows.getString(1)) || !"SQL".equals(rows.getString(2))
                        || !script.version().equals(rows.getString(3)) || !script.sha256().equals(rows.getString(4))
                        || rows.getLong(6) != 0 || rows.wasNull()) {
                    throw historyMismatch();
                }
                String fingerprint = rows.getString(5);
                lastCurrent = fingerprints.current().equals(fingerprint);
                if (!lastCurrent) {
                    if (!fingerprints.previous().equals(fingerprint)) {
                        throw historyMismatch();
                    }
                    previous++;
                }
                installed++;
            }
        }
        if (installed == 0 || index < manifest.scripts().size() - 1) {
            throw historyMismatch();
        }
        return new HistoryBO(installed, previous, index == manifest.scripts().size(), lastCurrent);
    }

    private static void requireIngressTables(Connection connection, boolean expected) throws SQLException {
        try (var query = connection.prepareStatement("""
                select relkind from pg_catalog.pg_class
                 where relnamespace = pg_catalog.to_regnamespace(?) and relname = ?
                """)) {
            query.setString(1, OWNER_SCHEMA);
            for (String table : TABLES) {
                query.setString(2, table);
                try (var rows = query.executeQuery()) {
                    if (rows.next() != expected || expected && !"r".equals(rows.getString(1))) {
                        throw historyMismatch();
                    }
                }
            }
        }
    }

    private static void updateHistory(Connection connection, String schema, int expected, FingerprintsBO fingerprints)
            throws SQLException {
        try (var statement = connection.prepareStatement(
                "update " + schema + ".ddl_history set route_fingerprint = ? where route_fingerprint = ?")) {
            statement.setString(1, fingerprints.current());
            statement.setString(2, fingerprints.previous());
            if (statement.executeUpdate() != expected) {
                throw rejected("SHOUBING_INGRESS_UPGRADE_HISTORY_CAS_FAILED");
            }
        }
    }

    private static long lockKey(String schema) {
        try {
            return ByteBuffer.wrap(MessageDigest.getInstance("SHA-256")
                    .digest(("egon-ddl:" + schema).getBytes(StandardCharsets.UTF_8))).getLong();
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA256_REQUIRED", failure);
        }
    }

    private static void rollback(Connection connection, Throwable original) {
        try {
            connection.rollback();
        } catch (SQLException failure) {
            if (original != failure) {
                original.addSuppressed(failure);
            }
        }
    }

    private static UpgradeFailureException historyMismatch() {
        return rejected("SHOUBING_INGRESS_UPGRADE_HISTORY_MISMATCH");
    }

    private static UpgradeFailureException rejected(String error) {
        return new UpgradeFailureException(error, null);
    }

    /** Contains only the coordinator's fixed stage code, safe for the offline CLI. */
    static final class UpgradeFailureException extends IllegalStateException {
        private UpgradeFailureException(String code, Throwable cause) {
            super(code, cause);
        }
    }

    private enum HistoryStateEnum { PREVIOUS, STAGED, COMPATIBILITY_TAIL, CURRENT }

    private record FingerprintsBO(String previous, String current) { }

    private record HistoryBO(int installed, int previousCount, boolean complete, boolean lastCurrent) {
        boolean allPrevious() { return previousCount == installed; }
        boolean allCurrent() { return previousCount == 0; }
        boolean onlyCurrentTail() { return installed > 1 && previousCount == installed - 1 && lastCurrent; }
    }

    private record HistoryPairBO(HistoryStateEnum state, HistoryBO owner, HistoryBO outbox) { }
}

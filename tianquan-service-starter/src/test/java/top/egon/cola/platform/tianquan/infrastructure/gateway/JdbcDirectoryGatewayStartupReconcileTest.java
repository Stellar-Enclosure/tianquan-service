package top.egon.cola.platform.tianquan.infrastructure.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.RbacGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TenantBootstrapPublisher;
import top.egon.cola.platform.tianquan.domain.gateway.TenantGatewayRouteGateway;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

class JdbcDirectoryGatewayStartupReconcileTest {

    private JdbcTemplate newH2Jdbc(String dbName) {
        DriverManagerDataSource ds = new DriverManagerDataSource(
                "jdbc:h2:mem:" + dbName + ";MODE=PostgreSQL;DB_CLOSE_DELAY=-1",
                "sa",
                ""
        );
        JdbcTemplate jdbc = new JdbcTemplate(ds);
        jdbc.execute("""
                CREATE TABLE tq_tenant (
                    id BIGINT PRIMARY KEY,
                    code VARCHAR(64) NOT NULL,
                    subdomain VARCHAR(64),
                    domain VARCHAR(255),
                    status VARCHAR(32) NOT NULL,
                    deleted BOOLEAN NOT NULL DEFAULT FALSE,
                    route_sync_status VARCHAR(32),
                    route_sync_message VARCHAR(512),
                    route_synced_at TIMESTAMP,
                    update_time TIMESTAMP
                )
                """);
        jdbc.execute("""
                CREATE TABLE tq_app (
                    app_code VARCHAR(64) PRIMARY KEY,
                    app_name VARCHAR(128),
                    sort_order INT DEFAULT 10
                )
                """);
        jdbc.execute("""
                CREATE TABLE tq_tenant_app_subscription (
                    tenant_id BIGINT NOT NULL,
                    app_code VARCHAR(64) NOT NULL,
                    effective_from TIMESTAMP,
                    effective_to TIMESTAMP,
                    create_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    update_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
                """);
        return jdbc;
    }

    @Test
    void reconcilesActiveTenantsOnStartupAndContinuesAfterFailure() {
        JdbcTemplate jdbc = newH2Jdbc("reconcile_startup_" + System.nanoTime());
        jdbc.update("INSERT INTO tq_app (app_code, app_name, sort_order) VALUES ('tianquan', '天权', 1), ('yuheng', '玉衡', 2), ('tianji', '天机', 3)");
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (1, 'control', 'control', 'control.stellar.k8s.internal.egon.top', 'ACTIVE', FALSE)");
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (2, 'broken', 'broken', 'broken.stellar.k8s.internal.egon.top', 'ACTIVE', FALSE)");
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (3, 'test1', '', 'test1.stellar.k8s.internal.egon.top', 'ACTIVE', FALSE)");
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (4, 'disabled', 'disabled', 'disabled.stellar.k8s.internal.egon.top', 'DISABLED', FALSE)");
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (5, 'nosub', '', '', 'ACTIVE', FALSE)");
        jdbc.update("INSERT INTO tq_tenant_app_subscription (tenant_id, app_code) VALUES (1, 'tianquan'), (1, 'yuheng'), (1, 'tianji'), (2, 'tianquan'), (3, 'yuheng')");

        List<String> syncedCalls = new ArrayList<>();
        TenantGatewayRouteGateway stubRouteGateway = new TenantGatewayRouteGateway() {
            @Override
            public boolean isEnabled() {
                return true;
            }

            @Override
            public String namespace() {
                return "ziwei-test";
            }

            @Override
            public String gatewayName() {
                return "stellar-test-gw";
            }

            @Override
            public String baseDomain() {
                return "stellar.k8s.internal.egon.top";
            }

            @Override
            public String buildDomain(String subdomain) {
                return subdomain + ".stellar.k8s.internal.egon.top";
            }

            @Override
            public RouteSyncResult syncTenantRoutes(String tenantCode, String subdomain, String status, List<String> subscribedApps) {
                syncedCalls.add(tenantCode + ":" + subdomain + ":" + String.join(",", subscribedApps));
                if ("broken".equals(tenantCode)) {
                    throw new IllegalStateException("simulated k8s error");
                }
                return new RouteSyncResult("SYNCED", "ok", List.of(tenantCode + "-entry"), buildDomain(subdomain));
            }

            @Override
            public RouteSyncResult deleteTenantRoutes(String tenantCode) {
                throw new AssertionError("Should not delete routes during startup reconcile");
            }
        };

        JdbcDirectoryGateway gateway = new JdbcDirectoryGateway(
                jdbc,
                new TianquanJsonSupport(new ObjectMapper()),
                mock(RbacGateway.class),
                mock(OperationLogGateway.class),
                stubRouteGateway,
                mock(TenantBootstrapPublisher.class),
                true
        );

        gateway.reconcileTenantRoutesOnStartup();

        assertEquals(3, syncedCalls.size());
        assertEquals("control:control:tianquan,yuheng,tianji", syncedCalls.get(0));
        assertEquals("broken:broken:tianquan", syncedCalls.get(1));
        assertEquals("test1:test1:yuheng", syncedCalls.get(2));

        Map<String, Object> controlRow = jdbc.queryForMap("SELECT route_sync_status FROM tq_tenant WHERE id = 1");
        assertEquals("SYNCED", controlRow.get("route_sync_status"));
        Map<String, Object> test1Row = jdbc.queryForMap("SELECT subdomain, route_sync_status FROM tq_tenant WHERE id = 3");
        assertEquals("test1", test1Row.get("subdomain"));
        assertEquals("SYNCED", test1Row.get("route_sync_status"));
    }

    @Test
    void skipsReconcileWhenGatewayDisabledOrToggleOff() {
        JdbcTemplate jdbc = newH2Jdbc("reconcile_skip_" + System.nanoTime());
        jdbc.update("INSERT INTO tq_tenant (id, code, subdomain, domain, status, deleted) VALUES (1, 'control', 'control', 'control.stellar.k8s.internal.egon.top', 'ACTIVE', FALSE)");

        List<String> syncedCalls = new ArrayList<>();
        TenantGatewayRouteGateway disabledGateway = new TenantGatewayRouteGateway() {
            @Override public boolean isEnabled() { return false; }
            @Override public String namespace() { return "ziwei-test"; }
            @Override public String gatewayName() { return "stellar-test-gw"; }
            @Override public String baseDomain() { return "stellar.k8s.internal.egon.top"; }
            @Override public String buildDomain(String subdomain) { return subdomain + ".stellar.k8s.internal.egon.top"; }
            @Override public RouteSyncResult syncTenantRoutes(String c, String s, String st, List<String> a) {
                syncedCalls.add(c);
                return new RouteSyncResult("SYNCED", "ok", List.of(), buildDomain(s));
            }
            @Override public RouteSyncResult deleteTenantRoutes(String c) {
                return new RouteSyncResult("DISABLED", "ok", List.of(), "");
            }
        };

        JdbcDirectoryGateway gatewayWhenDisabled = new JdbcDirectoryGateway(
                jdbc,
                new TianquanJsonSupport(new ObjectMapper()),
                mock(RbacGateway.class),
                mock(OperationLogGateway.class),
                disabledGateway,
                mock(TenantBootstrapPublisher.class),
                true
        );
        gatewayWhenDisabled.reconcileTenantRoutesOnStartup();
        assertTrue(syncedCalls.isEmpty());
    }
}

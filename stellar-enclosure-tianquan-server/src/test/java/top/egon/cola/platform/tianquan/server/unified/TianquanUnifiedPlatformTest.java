package top.egon.cola.platform.tianquan.server.unified;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end integration test executing the single authoritative SQL file
 * ({@code db/migration/tianquan/V1__init_tianquan.sql}) via Flyway and verifying
 * all refactored Directory, RBAC3, Resource Catalog, OAuth2/Security, and Operation Log rules.
 */
class TianquanUnifiedPlatformTest {

    private JdbcTemplate jdbc;
    private TianquanOperationLogService opLogService;
    private TianquanRbacService rbacService;
    private TianquanDirectoryService dirService;
    private TianquanOAuthAdminService oauthService;

    private final TianquanRequestContext.Actor superActor =
            new TianquanRequestContext.Actor(1L, "control", true, 1001L, 1001L, 101L, "stellar-tester");
    private final TianquanRequestContext.Actor test1Actor =
            new TianquanRequestContext.Actor(2L, "test1", false, 1002L, 1002L, 201L, "tenant-admin");

    @BeforeEach
    void setUp() {
        DriverManagerDataSource ds = new DriverManagerDataSource();
        ds.setDriverClassName("org.h2.Driver");
        ds.setUrl("jdbc:h2:mem:tq_unified_" + UUID.randomUUID().toString().replace("-", "")
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_DELAY=-1");
        ds.setUsername("sa");
        ds.setPassword("");

        Flyway flyway = Flyway.configure()
                .dataSource(ds)
                .schemas("public")
                .defaultSchema("public")
                .table("flyway_schema_history_tianquan")
                .locations("classpath:db/migration/tianquan")
                .load();
        flyway.migrate();

        jdbc = new JdbcTemplate(ds);
        TianquanJsonSupport json = new TianquanJsonSupport(new ObjectMapper().findAndRegisterModules());
        opLogService = new TianquanOperationLogService(jdbc, json);
        rbacService = new TianquanRbacService(jdbc, json, opLogService);
        dirService = new TianquanDirectoryService(jdbc, json, rbacService, opLogService);
        oauthService = new TianquanOAuthAdminService(jdbc, json, opLogService);
    }

    @Test
    void singleSqlAutoCreatesSchemaAndPreSeedsTenantsAppsRolesAndOAuth() {
        var tenants = dirService.listTenants(superActor, null, null, null);
        assertThat(tenants).hasSize(3);
        assertThat(tenants.getFirst().get("code")).isEqualTo("control");
        assertThat((List<?>) tenants.getFirst().get("subscribedApps")).hasSize(9);

        var apps = rbacService.listCatalogApps(superActor, false);
        assertThat(apps).hasSize(9);

        var tianquanMenus = (List<?>) apps.getFirst().get("menus");
        assertThat(tianquanMenus).hasSize(14);

        var superRoles = rbacService.listRoles(superActor, null, null, null, null, null);
        assertThat(superRoles.size()).isGreaterThanOrEqualTo(12);

        // Tenant admin cannot see SYSTEM_SUPER_ADMIN (-1) or TIANQUAN_ADMIN (platformAdmin) or test2 custom roles
        var test1Roles = rbacService.listRoles(test1Actor, null, null, null, null, null);
        assertThat(test1Roles).extracting(r -> r.get("code"))
                .doesNotContain("SYSTEM_SUPER_ADMIN", "TIANQUAN_ADMIN", "T2_EXP_CLERK", "TIANSHU_ADMIN")
                .contains("TENANT_ADMIN", "HR_APP_ADMIN", "EXPENSE_APP_ADMIN", "T1_EAST_HR", "T1_DEPT_APPROVER");
    }

    @Test
    void enforcesButtonScopeWithinPageQueryScopeAndAutoShrinksOnNarrowing() {
        // Initially save page scope = ALL, button 1062 (staff:edit) = ORG_AND_SUB -> kept as ORG_AND_SUB
        var r1 = rbacService.saveRoleGrants(test1Actor, 13L, Map.of(
                "pages", Map.of("106", Map.of("scope", "ALL", "targets", List.of())),
                "actions", Map.of("1062", Map.of("scope", "ORG_AND_SUB", "targets", List.of())),
                "fields", Map.of("10610", "WRITABLE")
        ));
        assertThat((List<?>) r1.get("shrunkActions")).isEmpty();

        // Narrow page query scope to DEPT while button 1062 still requests ORG_AND_SUB -> auto-shrunk to FOLLOW_PAGE!
        var r2 = rbacService.saveRoleGrants(test1Actor, 13L, Map.of(
                "pages", Map.of("106", Map.of("scope", "DEPT", "targets", List.of())),
                "actions", Map.of("1062", Map.of("scope", "ORG_AND_SUB", "targets", List.of())),
                "fields", Map.of("10610", "READONLY")
        ));
        assertThat((List<String>) r2.get("shrunkActions")).containsExactly("编辑职员档案");

        var grants = rbacService.getRoleGrants(test1Actor, 13L);
        @SuppressWarnings("unchecked")
        var actions = (Map<Long, Map<String, Object>>) grants.get("actions");
        assertThat(actions.get(1062L).get("scope")).isEqualTo("FOLLOW_PAGE");
    }

    @Test
    void resolvesRegionDataScopeThroughOrgRegionIdWithoutBusinessRegionColumn() {
        var matched = rbacService.resolveOrgsByRegionTargets(2L, List.of(
                Map.of("type", "REGION", "id", 203L, "includeSub", true) // 浙江省 -> 杭州市 -> T1-HZ
        ));
        assertThat(matched).hasSize(1);
        assertThat(matched.getFirst().get("code")).isEqualTo("T1-HZ");
    }

    @Test
    void blocksPositionDisableOrDeleteWhenOccupiedByActiveStaff() {
        // Position 203 is held by active staff 1003 (陈晓雪)
        assertThatThrownBy(() -> dirService.deletePosition(test1Actor, 203L))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("在职职员");

        assertThatThrownBy(() -> dirService.updatePosition(test1Actor, 203L, Map.of(
                "code", "POS-HRBP", "name", "资深 HRBP", "sequence", "BASIC", "grade", "P6", "status", "DISABLED"
        ))).isInstanceOf(IllegalStateException.class).hasMessageContaining("在职职员");

        // Invalid sequence/grade combination rejected
        assertThatThrownBy(() -> dirService.createPosition(test1Actor, Map.of(
                "code", "POS-BAD", "name", "错误职级", "sequence", "MANAGEMENT", "grade", "P5"
        ))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("M1 - M9");
    }

    @Test
    void enforcesRoleMutexOnStaffBindingAndCascadePrunesOnSubscriptionChange() {
        // SYSTEM_SUPER_ADMIN (1) and AUDIT_READONLY (12) are mutually exclusive
        assertThatThrownBy(() -> dirService.bindStaffRoles(superActor, 1001L, List.of(1L, 12L), "test mutex"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("角色互斥冲突");

        // Removing 'hr' from test1 subscribedApps automatically prunes T1_EAST_HR's HR menu grant!
        var res = dirService.updateTenantApps(superActor, 2L, Map.of("subscribedApps", List.of("tianquan", "expense")));
        assertThat((List<String>) res.get("cascadedRoles")).contains("华东人事专员");
    }

    @Test
    void supportsFullResourceCatalogCrudWithGrantCleanup() {
        var createdMenu = rbacService.createMenu(superActor, Map.of(
                "appCode", "hr", "group", "薪酬核算", "code", "hr.page.payroll", "name", "薪资单", "route", "/hr/payroll"));
        long menuId = ((Number) createdMenu.get("id")).longValue();

        var createdAct = rbacService.createAction(superActor, menuId, Map.of("code", "hr:payroll:issue", "name", "发放薪资"));
        long actId = ((Number) createdAct.get("id")).longValue();
        rbacService.updateAction(superActor, actId, Map.of("code", "hr:payroll:issue", "name", "批量发放薪资"));

        var createdFld = rbacService.createField(superActor, menuId, Map.of(
                "key", "payroll.netPay", "name", "实发工资", "sensitive", true, "defaultAccess", "HIDDEN"));
        long fldId = ((Number) createdFld.get("id")).longValue();
        rbacService.updateField(superActor, fldId, Map.of(
                "key", "payroll.netPay", "name", "实发净额", "sensitive", true, "defaultAccess", "MASKED"));

        rbacService.deleteField(superActor, fldId);
        rbacService.deleteAction(superActor, actId);
        rbacService.deleteMenu(superActor, menuId, "cleanup test");
    }

    @Test
    void supportsMultiDeviceSingleTerminalKickJwksRotationAndJsonOperationLogs() {
        // stellar-tester has 3 active sessions (sess-101, sess-102, sess-103)
        var before = oauthService.listSessions(superActor, "stellar-tester", null, null, null);
        assertThat(before).hasSize(3);
        assertThat(before.getFirst().get("activeDevicesForUser")).isEqualTo(3);

        // Kick ONLY session id=2 (iOS App) -> 2 browser sessions remain online!
        var kicked = oauthService.revokeSingleSession(superActor, 2L, "手机丢失仅踢出 App 端");
        assertThat(kicked.get("remainingDevices")).isEqualTo(2);

        var after = oauthService.listSessions(superActor, "stellar-tester", null, null, null);
        assertThat(after).hasSize(2);

        // Rotate JWKS signing key -> new ACTIVE key generated, previous ACTIVE demoted to VERIFY_ONLY
        var rotated = oauthService.rotateSigningKey(superActor, "quarterly rotation");
        assertThat(rotated.get("keyStatus")).isEqualTo("ACTIVE");
        var jwks = oauthService.publicJwks();
        assertThat((List<?>) jwks.get("keys")).hasSize(3);

        // Operation logs recorded with JSON summary searchable independently
        var logs = opLogService.query(superActor, "SECURITY_SESSION", null, null, null, null,
                "REVOKE", "SUCCESS", "手机丢失");
        assertThat(logs).hasSize(1);
        assertThat(((Map<?, ?>) logs.getFirst().get("summary")).get("remainingDevices")).isEqualTo(2);
    }
}

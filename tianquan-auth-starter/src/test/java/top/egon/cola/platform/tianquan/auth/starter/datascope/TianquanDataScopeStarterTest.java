package top.egon.cola.platform.tianquan.auth.starter.datascope;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.aop.AopAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import top.egon.cola.component.common.mybatis.datascope.EgonColaDataScopeContext;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthAutoConfiguration;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthProperties;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TianquanDataScopeStarterTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AopAutoConfiguration.class, TianquanAuthAutoConfiguration.class))
            .withUserConfiguration(DemoServiceConfig.class);

    @AfterEach
    void cleanup() {
        TianquanDataScopeContext.clear();
        EgonColaDataScopeContext.clear();
        MDC.clear();
    }

    @Test
    void shouldBindDeptAndSubScopeToBothHolderAndMpSdjContextViaAop() {
        contextRunner.run(ctx -> {
            DemoSecuredService svc = ctx.getBean(DemoSecuredService.class);
            TianquanMeDataScopeVO actor = new TianquanMeDataScopeVO(
                    2L, "acme", false, false, 1001L, 501L, "alice", "Alice",
                    10L, 201L, List.of(205L), List.of(10L), List.of(201L),
                    Set.of("DEPT_MGR"), Set.of("tianshu"),
                    Set.of("tianshu.page.configs"),
                    Set.of("tianshu:config:edit"),
                    Map.of("tianshu.page.configs", TianquanCompiledScopeVO.of("DEPT_AND_SUB", false, false, List.of(), List.of(201L, 202L, 205L))),
                    Map.of("tianshu:config:edit", TianquanCompiledScopeVO.of("DEPT", false, false, List.of(), List.of(201L)))
            );

            try (var ignored = TianquanDataScopeContext.openActor(actor)) {
                String sqlExpr = svc.readConfigs();
                assertThat(sqlExpr).contains("dept_id IN (201, 202, 205)");
                assertThat(sqlExpr).contains("create_user_id IN");
                assertThat(MDC.get("orgId")).isEqualTo("10");
                assertThat(MDC.get("deptId")).isEqualTo("201");

                // Write operation uses narrower actionScope (DEPT=201) while keeping queryScope (DEPT_AND_SUB=201,202,205)
                String writeExpr = svc.editConfig();
                assertThat(writeExpr).contains("query=(dept_id IN (201, 202, 205)");
                assertThat(writeExpr).contains("action=(dept_id = 201");
            }

            // Stack cleanly restored after closing scope
            assertThat(TianquanDataScopeContext.current()).isNull();
            assertThat(EgonColaDataScopeContext.current()).isNull();
            assertThat(MDC.get("orgId")).isNull();
            assertThat(MDC.get("deptId")).isNull();
        });
    }

    @Test
    void shouldEnforceMenuAndActionDenialAndSupportFallbackMenus() {
        contextRunner.run(ctx -> {
            DemoSecuredService svc = ctx.getBean(DemoSecuredService.class);
            TianquanMeDataScopeVO actor = new TianquanMeDataScopeVO(
                    2L, "acme", false, false, 1002L, 502L, "bob", "Bob",
                    10L, 202L, List.of(), List.of(10L), List.of(202L),
                    Set.of("VIEWER"), Set.of("tianxuan", "tianshu"),
                    Set.of("tianxuan.page.config.items"),
                    Set.of(),
                    Map.of("tianxuan.page.config.items", TianquanCompiledScopeVO.of("DEPT", false, false, List.of(), List.of(202L))),
                    Map.of()
            );

            try (var ignored = TianquanDataScopeContext.openActor(actor)) {
                // Fallback menu tianxuan.page.config.items satisfies readConfigs()
                String expr = svc.readConfigs();
                assertThat(expr).contains("dept_id = 202");

                // Missing action tianshu:config:edit throws 403
                assertThatThrownBy(svc::editConfig)
                        .isInstanceOf(TianquanDataScopeAccessDeniedException.class)
                        .hasMessageContaining("tianshu:config:edit");

                // Missing unrelated menu throws 403
                assertThatThrownBy(svc::readSecretMenu)
                        .isInstanceOf(TianquanDataScopeAccessDeniedException.class)
                        .hasMessageContaining("tianshu.page.secret");
            }
        });
    }

    @Test
    void shouldBuildParameterizedJdbcAndNamedSqlPredicates() {
        TianquanMeDataScopeVO actor = new TianquanMeDataScopeVO(
                2L, "acme", false, false, 1001L, 501L, "alice", "Alice",
                10L, 201L, List.of(), List.of(), List.of(),
                Set.of("USER"), Set.of("zongren"),
                Set.of("zongren.page.clients"), Set.of(),
                Map.of("zongren.page.clients", TianquanCompiledScopeVO.of("DEPT_AND_SUB", false, false, List.of(), List.of(201L, 202L))),
                Map.of()
        );
        TianquanCompiledScopeVO scope = actor.resolveMenuScope("zongren.page.clients");
        try (var ignored = TianquanDataScopeContext.openScope(actor, scope, scope, "zongren.page.clients", "")) {
            StringBuilder where = new StringBuilder("WHERE tenant_id = ? ");
            List<Object> params = new ArrayList<>();
            params.add(2L);
            TianquanDataScopeSqlHelper.appendReadPredicate(where, params, TianquanDataScopeSqlHelper.SqlColumns.standard("c"));
            assertThat(where.toString()).contains("c.dept_id IN (?, ?)");
            assertThat(where.toString()).contains("c.create_user_id IN");
            assertThat(params).contains(201L, 202L, "alice");

            StringBuilder namedWhere = new StringBuilder("WHERE tenant_id = :tid ");
            Map<String, Object> namedParams = new LinkedHashMap<>();
            namedParams.put("tid", 2L);
            TianquanDataScopeSqlHelper.appendNamedReadPredicate(namedWhere, namedParams, TianquanDataScopeSqlHelper.SqlColumns.standard("p"), "plan");
            assertThat(namedWhere.toString()).contains("p.dept_id IN (:plan_deptIds)");
            assertThat(namedParams.get("plan_deptIds")).isEqualTo(List.of(201L, 202L));
        }
    }

    @Test
    void shouldParseTianquanDataScopeJsonAndResolveBaseUrl() throws Exception {
        TianquanAuthProperties props = new TianquanAuthProperties();
        props.setJwksUri("http://tianquan-service.ziwei-test.svc.cluster.local:18120/oauth2/jwks");
        assertThat(props.resolveBaseUrl()).isEqualTo("http://tianquan-service.ziwei-test.svc.cluster.local:18120");

        String payload = """
                {
                  "tenantId": 2,
                  "tenantCode": "test1",
                  "superAdmin": false,
                  "userId": 2001,
                  "staffId": 3001,
                  "username": "dept_lead",
                  "realName": "Dept Lead",
                  "orgId": 100,
                  "deptId": 200,
                  "extraDeptIds": [205],
                  "roleCodes": ["DEPT_LEAD"],
                  "subscribedApps": ["tianquan", "yaoguang"],
                  "pageCodes": ["tianquan.page.staffs"],
                  "actionCodes": ["staff:edit"],
                  "menuScopes": {
                    "tianquan.page.staffs": {
                      "scope": "DEPT_AND_SUB",
                      "all": false,
                      "selfOnly": false,
                      "orgIds": [],
                      "deptIds": [200, 201, 205]
                    }
                  },
                  "actionScopes": {
                    "staff:edit": {
                      "scope": "DEPT",
                      "all": false,
                      "selfOnly": false,
                      "orgIds": [],
                      "deptIds": [200]
                    }
                  }
                }
                """;
        TianquanMeDataScopeVO parsed = TianquanHttpDataScopeClient.parseDataScope(new ObjectMapper().readTree(payload));
        assertThat(parsed.orgId()).isEqualTo(100L);
        assertThat(parsed.deptId()).isEqualTo(200L);
        assertThat(parsed.resolveMenuScope("tianquan.page.staffs").deptIds()).containsExactly(200L, 201L, 205L);
        assertThat(parsed.resolveActionScope("staff:edit", null, "tianquan.page.staffs").deptIds()).containsExactly(200L);
    }

    @Configuration
    static class DemoServiceConfig {
        @Bean
        DemoSecuredService demoSecuredService() {
            return new DemoSecuredService();
        }
    }

    static class DemoSecuredService {

        @TianquanDataScope(menu = "tianshu.page.configs", fallbackMenus = {"tianxuan.page.config.items"})
        public String readConfigs() {
            var snap = EgonColaDataScopeContext.current();
            assertThat(snap).isNotNull();
            assertThat(snap.actorOrgId()).isEqualTo(10L);
            return snap.queryScope().toExpression(null).toString();
        }

        @TianquanDataScope(
                menu = "tianshu.page.configs",
                fallbackMenus = {"tianxuan.page.config.items"},
                action = "tianshu:config:edit",
                mode = TianquanDataScope.Mode.WRITE
        )
        public String editConfig() {
            var snap = EgonColaDataScopeContext.current();
            assertThat(snap).isNotNull();
            return "query=" + snap.queryScope().toExpression(null)
                    + ";action=" + snap.actionScope().toExpression(null);
        }

        @TianquanDataScope(menu = "tianshu.page.secret")
        public String readSecretMenu() {
            return "ok";
        }
    }
}

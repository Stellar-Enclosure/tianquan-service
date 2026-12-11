package top.egon.cola.platform.tianquan.starter;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class TianquanColaPlatformTest {

    @Autowired
    private MockMvc mockMvc;

    private final ObjectMapper mapper = new ObjectMapper();

    private String loginAndGetToken(String tenantCode, String username, String password, String channel, String platform) throws Exception {
        String body = mapper.writeValueAsString(Map.of(
                "tenantCode", tenantCode,
                "username", username,
                "password", password,
                "channel", channel,
                "platform", platform
        ));
        MvcResult res = mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andReturn();
        Map<String, Object> root = mapper.readValue(res.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) root.get("data");
        return String.valueOf(data.get("accessToken"));
    }

    @Test
    void shouldAutoInitSqlLoginMultiDeviceAndKickSingleTerminal() throws Exception {
        String webToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "macOS Chrome 134");
        String appToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "APP", "iOS App 2.4");

        // Both tokens can query /me/permissions
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + webToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.superAdmin").value(true))
                .andExpect(jsonPath("$.data.menus.length()").value(14));

        // List online sessions and kick ONLY the APP session
        MvcResult listRes = mockMvc.perform(get("/api/v1/tianquan/security/sessions")
                        .param("username", "stellar-tester")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + webToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> listRoot = mapper.readValue(listRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> sessions = (List<Map<String, Object>>) listRoot.get("data");
        Map<String, Object> iosSession = sessions.stream()
                .filter(s -> "iOS App 2.4".equals(s.get("platform")))
                .findFirst().orElseThrow();
        long iosId = ((Number) iosSession.get("id")).longValue();

        mockMvc.perform(post("/api/v1/tianquan/security/sessions/" + iosId + "/revoke")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + webToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"测试单端踢线\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.platform").value("iOS App 2.4"));

        // Revoked APP token is 401; Web token stays 200
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + appToken))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + webToken))
                .andExpect(status().isOk());
    }

    @Test
    void shouldEnforceRbac3ButtonScopeAutoShrinkAndRegionToOrgResolution() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Test Runner");

        // Switch to test1 tenant via X-Tenant-Code as super admin
        MvcResult rolesRes = mockMvc.perform(get("/api/v1/tianquan/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-Tenant-Code", "test1"))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> rolesRoot = mapper.readValue(rolesRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> roles = (List<Map<String, Object>>) rolesRoot.get("data");
        Map<String, Object> customRole = roles.stream()
                .filter(r -> "T1_EAST_HR".equals(r.get("code")))
                .findFirst().orElseThrow();
        long roleId = ((Number) customRole.get("id")).longValue();

        // Fetch catalog to locate menuId + actionId
        MvcResult catRes = mockMvc.perform(get("/api/v1/tianquan/catalog/apps")
                        .param("onlySubscribed", "true")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-Tenant-Code", "test1"))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> catRoot = mapper.readValue(catRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> apps = (List<Map<String, Object>>) catRoot.get("data");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> menus = (List<Map<String, Object>>) apps.stream()
                .filter(a -> "tianquan".equals(a.get("appCode"))).findFirst().orElseThrow().get("menus");
        Map<String, Object> staffMenu = menus.stream()
                .filter(m -> "tianquan.page.staffs".equals(m.get("code"))).findFirst().orElseThrow();
        long staffMenuId = ((Number) staffMenu.get("id")).longValue();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> actions = (List<Map<String, Object>>) staffMenu.get("actions");
        long editActionId = ((Number) actions.getFirst().get("id")).longValue();

        // Save grant where PageQueryScope = SELF_DEPT (rank 4) while ActionScope = ALL (rank 1) -> must auto-shrink!
        String grantBody = mapper.writeValueAsString(Map.of(
                "pages", Map.of(String.valueOf(staffMenuId), Map.of("scope", "SELF_DEPT", "targets", List.of())),
                "actions", Map.of(String.valueOf(editActionId), Map.of("scope", "ALL", "targets", List.of())),
                "fields", Map.of(),
                "reason", "验证按钮权限不超过页面查询范围自动收缩"
        ));
        mockMvc.perform(put("/api/v1/tianquan/roles/" + roleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-Tenant-Code", "test1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.shrunkActions.length()").value(1));

        // Verify REGION -> org.region_id resolution endpoint
        MvcResult regRes = mockMvc.perform(get("/api/v1/tianquan/regions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-Tenant-Code", "test1"))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> regRoot = mapper.readValue(regRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> regions = (List<Map<String, Object>>) regRoot.get("data");
        long firstRegionId = ((Number) regions.getFirst().get("id")).longValue();

        mockMvc.perform(post("/api/v1/tianquan/datascope/resolve-regions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .header("X-Tenant-Code", "test1")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("targets", List.of(Map.of("targetType", "REGION", "targetId", firstRegionId))))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true));
    }

    @Test
    void shouldSupportCatalogCrudJwksRotationAndJsonOperationLogs() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Catalog Test");

        // Public JWKS endpoint requires no auth
        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys").isArray());

        // Rotate signing key
        mockMvc.perform(post("/api/v1/tianquan/security/keys/rotate")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"集成测试密钥轮转\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.kid").isNotEmpty());

        // Operation logs must contain JSON summary records
        mockMvc.perform(get("/api/v1/tianquan/operation-logs")
                        .param("biz", "SECURITY_JWKS")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)));

        // Tenant admin cannot view system-only Tenants page (403)
        String tenantAdminToken = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "Tenant Admin Test");
        mockMvc.perform(get("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tenantAdminToken))
                .andExpect(status().isForbidden());
    }
}

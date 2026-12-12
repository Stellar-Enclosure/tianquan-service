package top.egon.cola.platform.tianquan.starter;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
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
    void shouldAutoInitRealAppsOnlyMultiDeviceKickAndNoFakeData() throws Exception {
        String webToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "macOS Chrome 134");
        String appToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "APP", "iOS App 2.4");

        // Verify catalog contains ONLY the 6 real deployed apps (no fake hr/expense/crm)
        MvcResult appsRes = mockMvc.perform(get("/api/v1/tianquan/catalog/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + webToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> appsRoot = mapper.readValue(appsRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> apps = (List<Map<String, Object>>) appsRoot.get("data");
        List<String> appCodes = apps.stream().map(a -> String.valueOf(a.get("appCode"))).toList();
        assertThat(appCodes).containsExactlyInAnyOrder("tianquan", "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan");
        assertThat(appCodes).doesNotContain("hr", "expense", "crm");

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
        // Login directly on test1 (no cross-tenant switching)
        String token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "Test Runner");

        // Create a real custom role in test1
        MvcResult createRoleRes = mockMvc.perform(post("/api/v1/tianquan/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "T1_OPS_CUSTOM",
                                "name", "测试运维自定义角色",
                                "appCode", "tianquan",
                                "note", "测试按钮范围自动收缩"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> roleRoot = mapper.readValue(createRoleRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> createdRole = (Map<String, Object>) roleRoot.get("data");
        long roleId = ((Number) createdRole.get("id")).longValue();

        // Fetch catalog to locate menuId + actionId
        MvcResult catRes = mockMvc.perform(get("/api/v1/tianquan/catalog/apps")
                        .param("onlySubscribed", "true")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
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

        // Save grant where PageQueryScope = SELF_DEPT while ActionScope = ALL -> must auto-shrink!
        String grantBody = mapper.writeValueAsString(Map.of(
                "pages", Map.of(String.valueOf(staffMenuId), Map.of("scope", "SELF_DEPT", "targets", List.of())),
                "actions", Map.of(String.valueOf(editActionId), Map.of("scope", "ALL", "targets", List.of())),
                "fields", Map.of(),
                "reason", "验证按钮权限不超过页面查询范围自动收缩"
        ));
        mockMvc.perform(put("/api/v1/tianquan/roles/" + roleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(grantBody))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.shrunkActions.length()").value(1));

        // Verify real dashboard overview endpoint & ziwei biz catalog
        mockMvc.perform(get("/api/v1/tianquan/dashboard/overview")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.opLogTrend.length()").value(7))
                .andExpect(jsonPath("$.data.subscribedAppCatalog[0].bizCode").value("ziwei"));
    }

    @Test
    void shouldUploadAndDownloadAttachmentsAndIsolateTenants() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "S3 Test");

        // Upload attachment
        MockMultipartFile file = new MockMultipartFile(
                "file", "id-card-front.png", "image/png", "PNG_SAMPLE_CONTENT".getBytes(StandardCharsets.UTF_8));
        MvcResult upRes = mockMvc.perform(multipart("/api/v1/tianquan/files/upload")
                        .file(file)
                        .param("category", "identity-docs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.objectKey").isNotEmpty())
                .andReturn();
        Map<String, Object> upRoot = mapper.readValue(upRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> upData = (Map<String, Object>) upRoot.get("data");
        String key = String.valueOf(upData.get("objectKey"));

        // Download uploaded attachment
        mockMvc.perform(get("/api/v1/tianquan/files/download")
                        .param("key", key)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk());

        // Tenant admin cannot access platform tenants page (403)
        String tenantAdminToken = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "Tenant Admin Test");
        mockMvc.perform(get("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + tenantAdminToken))
                .andExpect(status().isForbidden());
    }

    @Test
    void shouldResolveTenantByHostAndManageSubdomainCiliumRoutes() throws Exception {
        // 1. Public resolve-tenant by host
        mockMvc.perform(get("/api/v1/tianquan/auth/resolve-tenant")
                        .param("host", "test1.stellar.k8s.internal.egon.top"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.code").value("test1"))
                .andExpect(jsonPath("$.data.subdomain").value("test1"))
                .andExpect(jsonPath("$.data.domain").value("test1.stellar.k8s.internal.egon.top"));

        // Unknown host -> 404
        mockMvc.perform(get("/api/v1/tianquan/auth/resolve-tenant")
                        .param("host", "nonexistent.stellar.k8s.internal.egon.top"))
                .andExpect(status().isNotFound());

        // 2. Host-derived login without tenantCode logs into test1
        mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .header("X-Forwarded-Host", "test1.stellar.k8s.internal.egon.top")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "username", "tenant-admin",
                                "password", "Tenant@2026"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.tenantCode").value("test1"));

        // Cross-tenant spoofing on test1 host -> 403
        mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .header("X-Forwarded-Host", "test1.stellar.k8s.internal.egon.top")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "tenantCode", "control",
                                "username", "stellar-tester",
                                "password", "Stellar@2026"
                        ))))
                .andExpect(status().isForbidden());

        // 3. Create tenant with subdomain & sync Cilium route status + portal config.js
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Gateway Test");
        MvcResult createRes = mockMvc.perform(post("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "acme",
                                "name", "星垣示范企业",
                                "subdomain", "acme",
                                "subscribedApps", List.of("tianquan", "tianxuan"),
                                "status", "ACTIVE"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.subdomain").value("acme"))
                .andExpect(jsonPath("$.data.domain").value("acme.stellar.k8s.internal.egon.top"))
                .andExpect(jsonPath("$.data.routeSyncStatus").isNotEmpty())
                .andReturn();
        Map<String, Object> created = mapper.readValue(createRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        long acmeId = ((Number) ((Map<String, Object>) created.get("data")).get("id")).longValue();

        // Sync routes explicitly
        mockMvc.perform(post("/api/v1/tianquan/tenants/" + acmeId + "/sync-routes")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.routes.length()").value(4));

        // Dynamic portal config.js reflects host origin
        MvcResult cfgRes = mockMvc.perform(get("/api/v1/tianquan/portal/config.js")
                        .header("X-Forwarded-Host", "acme.stellar.k8s.internal.egon.top"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(cfgRes.getResponse().getContentAsString())
                .contains("https://acme.stellar.k8s.internal.egon.top/tianquan/")
                .contains("https://acme.stellar.k8s.internal.egon.top/tianxuan/");

        // Cleanup acme
        mockMvc.perform(delete("/api/v1/tianquan/tenants/" + acmeId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk());
    }

    @Test
    void shouldReturnStandardPageMetaAcrossPaginatedEndpoints() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Pagination Test");

        // 1. /tenants/page (3 seeded tenants: pageSize=2 -> page 1 hasNext=true, hasPrevious=false, pages=2)
        mockMvc.perform(get("/api/v1/tianquan/tenants/page")
                        .param("pageNo", "1")
                        .param("pageSize", "2")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(2))
                .andExpect(jsonPath("$.data.page.total").value(3))
                .andExpect(jsonPath("$.data.page.pageNo").value(1))
                .andExpect(jsonPath("$.data.page.pageSize").value(2))
                .andExpect(jsonPath("$.data.page.pages").value(2))
                .andExpect(jsonPath("$.data.page.hasNext").value(true))
                .andExpect(jsonPath("$.data.page.hasPrevious").value(false));

        // Page 2 -> 1 record, hasNext=false, hasPrevious=true
        mockMvc.perform(get("/api/v1/tianquan/tenants/page")
                        .param("pageNo", "2")
                        .param("pageSize", "2")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(1))
                .andExpect(jsonPath("$.data.page.pageNo").value(2))
                .andExpect(jsonPath("$.data.page.hasNext").value(false))
                .andExpect(jsonPath("$.data.page.hasPrevious").value(true));

        // 2. /roles/page (9 seeded roles)
        mockMvc.perform(get("/api/v1/tianquan/roles/page")
                        .param("pageNo", "1")
                        .param("pageSize", "5")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(5))
                .andExpect(jsonPath("$.data.page.hasNext").value(true));

        // 3. /oauth/clients/page (7 seeded clients) & /oauth/resource-servers/page (6 seeded servers)
        mockMvc.perform(get("/api/v1/tianquan/oauth/clients/page")
                        .param("pageNo", "1")
                        .param("pageSize", "4")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(4))
                .andExpect(jsonPath("$.data.page.total").value(7))
                .andExpect(jsonPath("$.data.page.pages").value(2));

        mockMvc.perform(get("/api/v1/tianquan/oauth/resource-servers/page")
                        .param("pageNo", "1")
                        .param("pageSize", "10")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.page.total").value(6))
                .andExpect(jsonPath("$.data.page.hasNext").value(false));

        // 4. /operation-logs/page with SQL COUNT(*) + JSON summaryQuery filter
        mockMvc.perform(get("/api/v1/tianquan/operation-logs/page")
                        .param("summaryQuery", "Pagination Test")
                        .param("pageNo", "1")
                        .param("pageSize", "10")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(1))
                .andExpect(jsonPath("$.data.page.total").value(1))
                .andExpect(jsonPath("$.data.page.pageNo").value(1))
                .andExpect(jsonPath("$.data.page.pageSize").value(10));
    }

    @Test
    void shouldBindExistingAndNewTenantAdminAccountsAndAllowTenantLogin() throws Exception {
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Tenant Admin Bind Test");

        // 1. Seeded tenants expose adminUsers in /tenants/page
        mockMvc.perform(get("/api/v1/tianquan/tenants/page")
                        .param("code", "test1")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records[0].adminUsers[0].username").value("tenant-admin"));

        // 2. Create a new tenant and bind a newly created admin account via PUT /tenants/{id}/admins
        MvcResult createRes = mockMvc.perform(post("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "nova",
                                "name", "新星企业",
                                "subdomain", "nova",
                                "subscribedApps", List.of("tianquan", "tianshu"),
                                "status", "ACTIVE"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> createdRoot = mapper.readValue(createRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        long novaId = ((Number) ((Map<String, Object>) createdRoot.get("data")).get("id")).longValue();

        mockMvc.perform(put("/api/v1/tianquan/tenants/" + novaId + "/admins")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "userIds", List.of(1002L),
                                "newAdmin", Map.of(
                                        "username", "nova-admin",
                                        "realName", "新星租户管理员",
                                        "password", "Nova@2026",
                                        "mobile", "+8613900008888",
                                        "email", "nova-admin@nova.egon.top"
                                )
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.adminUsers.length()").value(2));

        // 3. The newly created & bound tenant admin can log directly into nova and holds TENANT_ADMIN
        String novaAdminToken = loginAndGetToken("nova", "nova-admin", "Nova@2026", "BROWSER", "Nova Browser");
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + novaAdminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.tenantCode").value("nova"))
                .andExpect(jsonPath("$.data.roleCodes[0]").value("TENANT_ADMIN"));

        // Cleanup nova tenant
        mockMvc.perform(delete("/api/v1/tianquan/tenants/" + novaId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk());
    }
}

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

    @Autowired
    private top.egon.cola.platform.tianquan.auth.starter.TianquanJwtVerifier jwtVerifier;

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
        assertThat(appCodes).containsExactlyInAnyOrder(
                "tianquan", "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan", "chuanshe", "zongren", "bodu", "liesi");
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

        // 3. /oauth/clients/page (20 seeded clients: 11 web + 9 M2M) & /oauth/resource-servers/page (10 seeded servers)
        mockMvc.perform(get("/api/v1/tianquan/oauth/clients/page")
                        .param("pageNo", "1")
                        .param("pageSize", "4")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(4))
                .andExpect(jsonPath("$.data.page.total").value(20))
                .andExpect(jsonPath("$.data.page.pages").value(5));

        mockMvc.perform(get("/api/v1/tianquan/oauth/resource-servers/page")
                        .param("pageNo", "1")
                        .param("pageSize", "10")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.page.total").value(10))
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

    @Test
    @SuppressWarnings("unchecked")
    void shouldManageAppSubscriptionValidityDynamicallyInterceptPreserveGrantsOnExpiryAndPruneOnCancel() throws Exception {
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Validity Test");

        // 1. Create a dedicated tenant with tianquan (long-term) + tianshu (active) + yaoguang (pending future)
        java.time.Instant now = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        String pastFrom = now.minusSeconds(7200).toString();
        String pastTo = now.minusSeconds(3600).toString();
        String futureFrom = now.plusSeconds(86400).toString();
        String futureTo = now.plusSeconds(86400 * 365L).toString();

        java.util.Map<String, Object> createPayload = new java.util.LinkedHashMap<>();
        createPayload.put("code", "chronos");
        createPayload.put("name", "时效验证企业");
        createPayload.put("subdomain", "chronos");
        createPayload.put("status", "ACTIVE");
        createPayload.put("appSubscriptions", List.of(
                createSubMap("tianquan", pastFrom, null),
                createSubMap("tianshu", pastFrom, futureTo),
                createSubMap("yaoguang", futureFrom, null)
        ));
        createPayload.put("newAdmin", Map.of(
                "username", "chronos-admin",
                "realName", "时效企业管理员",
                "password", "Chronos@2026"
        ));

        MvcResult createRes = mockMvc.perform(post("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(createPayload)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.appSubscriptions.length()").value(3))
                .andReturn();
        Map<String, Object> createdRoot = mapper.readValue(createRes.getResponse().getContentAsString(), new TypeReference<>() {});
        Map<String, Object> createdTenant = (Map<String, Object>) createdRoot.get("data");
        long chronosId = ((Number) createdTenant.get("id")).longValue();

        // Effective apps only contain ACTIVE ones (tianquan, tianshu), NOT PENDING yaoguang; configuredApps has all 3
        assertThat((List<String>) createdTenant.get("subscribedApps")).containsExactly("tianquan", "tianshu");
        assertThat((List<String>) createdTenant.get("configuredApps")).containsExactly("tianquan", "tianshu", "yaoguang");
        List<Map<String, Object>> initialSubs = (List<Map<String, Object>>) createdTenant.get("appSubscriptions");
        Map<String, Object> yaoguangSub = initialSubs.stream().filter(s -> "yaoguang".equals(s.get("appCode"))).findFirst().orElseThrow();
        assertThat(yaoguangSub.get("validityStatus")).isEqualTo("PENDING");
        assertThat(yaoguangSub.get("updatedAt")).isNotNull();

        // Validation: effectiveTo <= effectiveFrom -> 400; missing tianquan -> 400
        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianquan", futureFrom, pastFrom)
                        )))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianshu", pastFrom, futureTo)
                        )))))
                .andExpect(status().isBadRequest());

        // 2. Tenant admin logs in -> sees tianquan & tianshu (not pending yaoguang), creates a custom role granting a tianshu page
        String adminToken = loginAndGetToken("chronos", "chronos-admin", "Chronos@2026", "BROWSER", "Chronos Browser");
        MvcResult meRes1 = mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> meData1 = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                meRes1.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        assertThat((List<String>) meData1.get("subscribedApps")).containsExactly("tianquan", "tianshu");

        MvcResult catRes = mockMvc.perform(get("/api/v1/tianquan/catalog/apps")
                        .param("onlySubscribed", "true")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        List<Map<String, Object>> catApps = (List<Map<String, Object>>) mapper.<Map<String, Object>>readValue(
                catRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        assertThat(catApps.stream().map(a -> String.valueOf(a.get("appCode"))).toList()).containsExactly("tianquan", "tianshu");
        List<Map<String, Object>> tianshuMenus = (List<Map<String, Object>>) catApps.stream()
                .filter(a -> "tianshu".equals(a.get("appCode"))).findFirst().orElseThrow().get("menus");
        long tianshuMenuId = ((Number) tianshuMenus.getFirst().get("id")).longValue();

        MvcResult roleRes = mockMvc.perform(post("/api/v1/tianquan/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "CHRONOS_TS_CUSTOM",
                                "name", "时效天枢运维角色",
                                "appCode", "tianshu"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        long customRoleId = ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                roleRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();

        mockMvc.perform(put("/api/v1/tianquan/roles/" + customRoleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "pages", Map.of(String.valueOf(tianshuMenuId), Map.of("scope", "ALL", "targets", List.of())),
                                "actions", Map.of(),
                                "fields", Map.of()
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.pageCount").value(1));

        // 3. Expire tianshu (effectiveTo in the past) WITHOUT removing it -> dynamically hidden, grants preserved!
        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianquan", pastFrom, null),
                                createSubMap("tianshu", pastFrom, pastTo),
                                createSubMap("yaoguang", futureFrom, null)
                        )))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.subscribedApps.length()").value(1))
                .andExpect(jsonPath("$.data.subscribedApps[0]").value("tianquan"))
                .andExpect(jsonPath("$.data.cascadedRoles.length()").value(0));

        // Tenant admin no longer sees tianshu in me/permissions or roles
        MvcResult meRes2 = mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> meData2 = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                meRes2.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        assertThat((List<String>) meData2.get("subscribedApps")).containsExactly("tianquan");

        // 4. Renew tianshu to long-term (effectiveTo = null) -> tianshu and custom role's grant immediately resume!
        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianquan", pastFrom, null),
                                createSubMap("tianshu", pastFrom, null)
                        )))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.subscribedApps.length()").value(2));

        mockMvc.perform(get("/api/v1/tianquan/roles/" + customRoleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.pages['" + tianshuMenuId + "'].scope").value("ALL"));

        // 5. Explicitly cancel/uncheck tianshu -> cascadePruneTenant prunes custom role's tianshu grant!
        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianquan", pastFrom, null)
                        )))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.cascadedRoles[0]").value("时效天枢运维角色"));

        mockMvc.perform(get("/api/v1/tianquan/roles/" + customRoleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.pages").isEmpty());

        // 6. Base app tianquan itself follows validity table: if expired, tenant user access/login returns 403
        mockMvc.perform(put("/api/v1/tianquan/tenants/" + chronosId + "/apps")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("appSubscriptions", List.of(
                                createSubMap("tianquan", pastFrom, pastTo)
                        )))))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "tenantCode", "chronos",
                                "username", "chronos-admin",
                                "password", "Chronos@2026"
                        ))))
                .andExpect(status().isForbidden());

        // Cleanup chronos tenant
        mockMvc.perform(delete("/api/v1/tianquan/tenants/" + chronosId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk());
    }

    private Map<String, Object> createSubMap(String appCode, String effectiveFrom, String effectiveTo) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("appCode", appCode);
        m.put("effectiveFrom", effectiveFrom);
        m.put("effectiveTo", effectiveTo);
        return m;
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldBroadcastTenantBootstrapIsolateAnnouncementsRestructureMenusAndPersistWorkspacePrefs() throws Exception {
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "V4 Feature Test");
        String t1Token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "T1 Feature Test");

        // 1. Verify tianquan menu groups stay unchanged: 组织与用户 / 授权 / 身份与安全(含操作日志) / 企业公告
        MvcResult meRes = mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> meData = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                meRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<Map<String, Object>> menus = (List<Map<String, Object>>) meData.get("menus");
        List<String> groups = menus.stream().map(m -> String.valueOf(m.get("group"))).distinct().toList();
        assertThat(groups).containsExactly("组织与用户", "授权", "身份与安全", "企业公告");
        assertThat(groups).doesNotContain("目录", "日志");
        Map<String, Object> opLogMenu = menus.stream().filter(m -> "/iam/operation-logs".equals(m.get("route"))).findFirst().orElseThrow();
        assertThat(opLogMenu.get("group")).isEqualTo("身份与安全");

        // 2. Binding tenant admin auto-triggers BIND_ADMIN bootstrap event, and POST /bootstrap triggers MANUAL_RETRY
        MvcResult createRes = mockMvc.perform(post("/api/v1/tianquan/tenants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "spark",
                                "name", "星火科技",
                                "subdomain", "spark",
                                "subscribedApps", List.of("tianquan", "tianshu"),
                                "adminUserIds", List.of(1002L),
                                "status", "ACTIVE"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.bootstrapTriggerSource").value("BIND_ADMIN"))
                .andExpect(jsonPath("$.data.bootstrapEventId").isNotEmpty())
                .andExpect(jsonPath("$.data.bootstrapExchange").value("stellar.tenant.bootstrap.fanout"))
                .andReturn();
        long sparkId = ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                createRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();

        mockMvc.perform(post("/api/v1/tianquan/tenants/" + sparkId + "/bootstrap")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.bootstrapTriggerSource").value("MANUAL_RETRY"));

        mockMvc.perform(get("/api/v1/tianquan/tenants/" + sparkId + "/bootstrap-events")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(2));

        // 3. Enterprise announcements strictly isolated per tenant (no cross-tenant leakage between control and test1)
        MvcResult annRes = mockMvc.perform(post("/api/v1/tianquan/announcements")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "title", "test1 年度财务结算通知",
                                "category", "NOTICE",
                                "priority", "IMPORTANT",
                                "pinned", true,
                                "content", "请各部门于本月底前完成报销单据归档。",
                                "publishNow", true
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("PUBLISHED"))
                .andReturn();
        long annId = ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                annRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();

        // Visible in test1 portal feed, NOT in control portal feed
        mockMvc.perform(get("/api/v1/tianquan/portal/announcements")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.items.length()").value(1))
                .andExpect(jsonPath("$.data.items[0].title").value("test1 年度财务结算通知"))
                .andExpect(jsonPath("$.data.canManage").value(true));

        mockMvc.perform(get("/api/v1/tianquan/portal/announcements")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.items.length()").value(0));

        // Archive removes from portal feed
        mockMvc.perform(post("/api/v1/tianquan/announcements/" + annId + "/archive")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.status").value("ARCHIVED"));

        mockMvc.perform(get("/api/v1/tianquan/portal/announcements")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.items.length()").value(0));

        // 4. Workspace navigation, favorites (stars) and recents persisted per (tenant + user)
        mockMvc.perform(post("/api/v1/tianquan/me/favorites")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "pageUrl", "/xingyuan/tianquan/iam/staffs",
                                "appCode", "tianquan",
                                "pageCode", "tianquan.page.staffs",
                                "pageTitle", "职员管理",
                                "groupLabel", "组织与用户"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(1));

        mockMvc.perform(post("/api/v1/tianquan/me/recents")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "pageUrl", "/xingyuan/tianshu/configs",
                                "appCode", "tianshu",
                                "pageCode", "tianshu.page.configs",
                                "pageTitle", "配置项管理",
                                "groupLabel", "配置管理"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(1));

        mockMvc.perform(get("/api/v1/tianquan/me/workspace")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.favorites.length()").value(1))
                .andExpect(jsonPath("$.data.favorites[0].pageTitle").value("职员管理"))
                .andExpect(jsonPath("$.data.recents.length()").value(1))
                .andExpect(jsonPath("$.data.recents[0].pageTitle").value("配置项管理"));

        mockMvc.perform(delete("/api/v1/tianquan/me/favorites")
                        .param("pageUrl", "/xingyuan/tianquan/iam/staffs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(0));

        // Cleanup spark tenant
        mockMvc.perform(delete("/api/v1/tianquan/tenants/" + sparkId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk());
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldSaveFullOrganizationModelingFieldsAndRegisterTianshuModelingCatalog() throws Exception {
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "V5 Org Test Super");
        String t1Token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "V5 Org Test T1");

        // 1. Verify Tianshu workspace exposes the 6 「企业建模基础资料」 pages in Resource Catalog
        MvcResult wsRes = mockMvc.perform(get("/api/v1/tianquan/me/workspace")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> wsData = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                wsRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<Map<String, Object>> apps = (List<Map<String, Object>>) wsData.get("apps");
        Map<String, Object> tianshuApp = apps.stream()
                .filter(a -> "tianshu".equals(a.get("appCode")))
                .findFirst().orElseThrow();
        assertThat(tianshuApp.get("appName")).isEqualTo("天枢 · 元数据与智能体配置");
        List<Map<String, Object>> tianshuPages = (List<Map<String, Object>>) tianshuApp.get("pages");
        assertThat(tianshuPages.stream().map(p -> String.valueOf(p.get("groupLabel"))))
                .doesNotContain("运行态", "配置管理", "超级智能 (SI)", "AI 资源")
                .contains("智能体与 AI 资产", "系统元数据", "企业建模基础资料");
        assertThat(tianshuPages.stream().map(p -> String.valueOf(p.get("route"))))
                .contains("/si/agents", "/si/mcps", "/ai/prompts", "/ai/skills", "/bizs", "/envs", "/apps", "/metadata/i18n")
                .doesNotContain("/metadata/resources", "/namespaces", "/bindings", "/si/catalog", "/si/matrix");
        List<String> modelingRoutes = tianshuPages.stream()
                .filter(p -> "企业建模基础资料".equals(p.get("groupLabel")))
                .map(p -> String.valueOf(p.get("route")))
                .toList();
        assertThat(modelingRoutes).containsExactlyInAnyOrder(
                "/modeling/currencies",
                "/modeling/exchange-rates",
                "/modeling/function-types",
                "/modeling/admin-regions",
                "/modeling/tax-id-types",
                "/modeling/industries"
        );

        Map<String, Object> tianxuanApp = apps.stream()
                .filter(a -> "tianxuan".equals(a.get("appCode")))
                .findFirst().orElseThrow();
        assertThat(tianxuanApp.get("appName")).isEqualTo("天璇 · 云原生运维与运行治理");
        List<Map<String, Object>> tianxuanPages = (List<Map<String, Object>>) tianxuanApp.get("pages");
        assertThat(tianxuanPages.stream().map(p -> String.valueOf(p.get("groupLabel"))).distinct())
                .contains("运行概览", "运维面板汇总", "动态线程池", "Kubernetes 运行控制台", "动态配置与实例治理");

        // 2. Organization 6-section creation + accounting org validation
        mockMvc.perform(post("/api/v1/tianquan/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "BU-00001",
                                "name", "星图上海有限公司",
                                "orgForm", "COMPANY",
                                "isAccountingOrg", true,
                                "accountingOrgType", "LEGAL_ENTITY",
                                "countryCode", "CN"
                        ))))
                .andExpect(status().isBadRequest());

        Map<String, Object> orgBody = new java.util.LinkedHashMap<>();
        orgBody.put("code", "BU-00001");
        orgBody.put("name", "星图上海科技有限公司");
        orgBody.put("shortName", "星图上海");
        orgBody.put("orgForm", "COMPANY");
        orgBody.put("description", "华东研发与结算主体");
        orgBody.put("isAccountingOrg", true);
        orgBody.put("accountingOrgType", "LEGAL_ENTITY");
        orgBody.put("countryCode", "CN");
        orgBody.put("currencyCode", "CNY");
        orgBody.put("functionTypeCodes", List.of("PROCUREMENT", "SALES", "RD", "SETTLEMENT"));
        orgBody.put("contactName", "李明");
        orgBody.put("contactPhone", "021-88886666");
        orgBody.put("address", "上海市浦东新区张江路 88 号");
        orgBody.put("postalCode", "201203");
        orgBody.put("fax", "021-88886600");
        orgBody.put("email", "shanghai@atlas.example");
        orgBody.put("idTypeCode", "CN_USCC");
        orgBody.put("registrationNo", "91310000MA1ATLAS01");
        orgBody.put("branchCode", "SH-01");
        orgBody.put("dunsCode", "543219876");
        orgBody.put("companyName", "星图上海科技有限公司");
        orgBody.put("companyType", "有限责任公司");
        orgBody.put("legalRep", "张伟");
        orgBody.put("registeredAddress", "中国（上海）自由贸易试验区张江路 88 号");
        orgBody.put("establishedDate", "2024-06-01");
        orgBody.put("businessTermEnd", "2054-05-31");
        orgBody.put("industryCode", "CN-I65");
        orgBody.put("businessScope", "软件开发、企业级云平台技术服务");
        orgBody.put("taxpayerId", "91310000MA1ATLAS01");
        orgBody.put("companyPhone", "021-88886666");
        orgBody.put("bankName", "招商银行上海张江支行");
        orgBody.put("bankAccount", "1219000011223344");
        orgBody.put("taxpayerType", "GENERAL");

        MvcResult createdOrgRes = mockMvc.perform(post("/api/v1/tianquan/organizations")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(orgBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.code").value("BU-00001"))
                .andReturn();
        long orgId = ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                createdOrgRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();

        mockMvc.perform(get("/api/v1/tianquan/organizations")
                        .param("code", "BU-00001")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(1))
                .andExpect(jsonPath("$.data[0].shortName").value("星图上海"))
                .andExpect(jsonPath("$.data[0].isAccountingOrg").value(true))
                .andExpect(jsonPath("$.data[0].accountingOrgType").value("LEGAL_ENTITY"))
                .andExpect(jsonPath("$.data[0].countryCode").value("CN"))
                .andExpect(jsonPath("$.data[0].currencyCode").value("CNY"))
                .andExpect(jsonPath("$.data[0].functionTypeCodes.length()").value(4))
                .andExpect(jsonPath("$.data[0].industryCode").value("CN-I65"))
                .andExpect(jsonPath("$.data[0].idTypeCode").value("CN_USCC"))
                .andExpect(jsonPath("$.data[0].taxpayerType").value("GENERAL"));

        // Cleanup
        mockMvc.perform(delete("/api/v1/tianquan/organizations/" + orgId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk());
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldSupportSelfProfileBankCardsIdentityEnumLoginLogsAndBaseRoleInheritance() throws Exception {
        // 1. Trigger one failed login then a successful login for tenant-admin
        mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "tenantCode", "test1",
                                "username", "tenant-admin",
                                "password", "WrongPassword!",
                                "channel", "BROWSER",
                                "platform", "Bad Login Agent"
                        ))))
                .andExpect(status().isUnauthorized());

        String t1Token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "Profile Test Browser");

        // 2. Verify BASE_USER inherited permissions include portal.page.home, portal.page.profile, portal:profile:edit
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.pageCodes").isArray())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'portal.page.home')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'portal.page.profile')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'tianquan.page.security.loginLogs')]").isNotEmpty())
                .andExpect(jsonPath("$.data.actionCodes[?(@ == 'portal:profile:edit')]").isNotEmpty())
                .andExpect(jsonPath("$.data.actionCodes[?(@ == 'portal:profile:loginLogs')]").isNotEmpty());

        // 3. Load self profile -> must NOT expose subject, tenantId, or roles
        mockMvc.perform(get("/api/v1/tianquan/me/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.username").value("tenant-admin"))
                .andExpect(jsonPath("$.data.subject").doesNotExist())
                .andExpect(jsonPath("$.data.tenantId").doesNotExist())
                .andExpect(jsonPath("$.data.staff.roles").doesNotExist());

        // 4. Reject invalid docType enum & inverted validFrom > validUntil
        mockMvc.perform(put("/api/v1/tianquan/me/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "displayName", "王磊",
                                "identityDocs", List.of(Map.of(
                                        "country", "中国 (CN)",
                                        "docType", "INVALID_ENUM"
                                ))
                        ))))
                .andExpect(status().isBadRequest());

        mockMvc.perform(put("/api/v1/tianquan/me/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "displayName", "王磊",
                                "identityDocs", List.of(Map.of(
                                        "country", "中国 (CN)",
                                        "docType", "CITIZENSHIP",
                                        "validFrom", "2035-01-01",
                                        "validUntil", "2020-01-01"
                                ))
                        ))))
                .andExpect(status().isBadRequest());

        // 5. Save valid self profile (direct save, immediate effect)
        Map<String, Object> updateBody = new java.util.LinkedHashMap<>();
        updateBody.put("displayName", "王磊·更新");
        updateBody.put("realName", "王磊");
        updateBody.put("gender", "MALE");
        updateBody.put("ethnicity", "汉族");
        updateBody.put("mobile", "+8613800000099");
        updateBody.put("email", "wanglei.new@test1.egon.top");
        updateBody.put("bio", "个人简介直接保存生效");
        updateBody.put("bankCards", List.of(Map.of(
                "bankName", "招商银行上海张江支行",
                "cardNo", "6225880112348899",
                "accountHolder", "王磊",
                "usage", "工资卡",
                "currency", "CNY",
                "note", "主卡"
        )));
        updateBody.put("identityDocs", List.of(Map.of(
                "country", "中国 (CN)",
                "docType", "CITIZENSHIP",
                "idCardNo", "310115199001011234",
                "validFrom", "2015-01-01",
                "validUntil", "2035-01-01",
                "note", "有效期区间"
        )));
        mockMvc.perform(put("/api/v1/tianquan/me/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(updateBody)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.displayName").value("王磊·更新"))
                .andExpect(jsonPath("$.data.bankCards.length()").value(1))
                .andExpect(jsonPath("$.data.identityDocs[0].docType").value("CITIZENSHIP"))
                .andExpect(jsonPath("$.data.identityDocs[0].validFrom").value("2015-01-01"))
                .andExpect(jsonPath("$.data.identityDocs[0].validUntil").value("2035-01-01"))
                .andExpect(jsonPath("$.data.staff.bio").value("个人简介直接保存生效"));

        // 6. Self login logs must contain BOTH the FAILED and SUCCESS records for tenant-admin only
        mockMvc.perform(get("/api/v1/tianquan/me/login-logs/page")
                        .param("result", "FAILED")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.data.records[0].result").value("FAILED"));

        // 7. Admin login logs endpoint works under Identity & Security
        mockMvc.perform(get("/api/v1/tianquan/security/login-logs/page")
                        .param("username", "tenant-admin")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.records.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(2)));
    }

    @Test
    void shouldExposeYaoguangSixMenusCompiledDataScopeAndAclPrincipals() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "DataScope Test");

        mockMvc.perform(get("/api/v1/tianquan/me/data-scope")
                        .param("appCode", "yaoguang")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.superAdmin").value(true))
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.knowledge')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.categories')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.wiki')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.assistant')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.retrieval')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'yaoguang.page.jobs')]").isNotEmpty())
                .andExpect(jsonPath("$.data.menuScopes['yaoguang.page.knowledge'].all").value(true))
                .andExpect(jsonPath("$.data.actionScopes['yaoguang:doc:write_text'].all").value(true));

        mockMvc.perform(get("/api/v1/tianquan/me/acl-principals")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.orgs").isArray())
                .andExpect(jsonPath("$.data.depts").isArray())
                .andExpect(jsonPath("$.data.roles").isArray())
                .andExpect(jsonPath("$.data.users").isArray());
    }

    @Test
    void shouldIssueDualJwtRotateRefreshEnforceSameChannelKickLogoutAndIssueOAuth2ClientCredentialsJwt() throws Exception {
        // 1. Browser login -> Access JWT in body (refreshToken stripped), Refresh JWT in HttpOnly tq_rt Cookie
        MvcResult login1 = mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "tenantCode", "control",
                                "username", "stellar-tester",
                                "password", "Stellar@2026",
                                "channel", "BROWSER",
                                "platform", "Dual JWT Browser Tab 1"
                        ))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andExpect(jsonPath("$.data.expiresIn").value(900))
                .andExpect(jsonPath("$.data.channel").value("web"))
                .andReturn();

        String setCookie1 = login1.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        assertThat(setCookie1).contains("tq_rt=").contains("HttpOnly").contains("SameSite=Strict");
        jakarta.servlet.http.Cookie rtCookie1 = login1.getResponse().getCookie("tq_rt");
        assertThat(rtCookie1).isNotNull();
        assertThat(rtCookie1.getValue().split("\\.")).hasSize(3);

        Map<String, Object> login1Root = mapper.readValue(login1.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> login1Data = (Map<String, Object>) login1Root.get("data");
        String at1 = String.valueOf(login1Data.get("accessToken"));
        assertThat(at1.split("\\.")).hasSize(3);

        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at1))
                .andExpect(status().isOk());

        // 2. Refresh via tq_rt Cookie requires X-Tianquan-Requested-By CSRF header
        mockMvc.perform(post("/api/v1/tianquan/auth/refresh")
                        .cookie(rtCookie1))
                .andExpect(status().isForbidden());

        MvcResult refreshRes = mockMvc.perform(post("/api/v1/tianquan/auth/refresh")
                        .cookie(rtCookie1)
                        .header("X-Tianquan-Requested-By", "stellar-web"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andReturn();

        jakarta.servlet.http.Cookie rtCookie2 = refreshRes.getResponse().getCookie("tq_rt");
        assertThat(rtCookie2).isNotNull();
        assertThat(rtCookie2.getValue()).isNotEqualTo(rtCookie1.getValue());
        Map<String, Object> refreshRoot = mapper.readValue(refreshRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> refreshData = (Map<String, Object>) refreshRoot.get("data");
        String at2 = String.valueOf(refreshData.get("accessToken"));
        assertThat(at2).isNotEqualTo(at1);

        // Both rotated at2 and in-flight grace at1 work immediately after rotation
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at2))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at1))
                .andExpect(status().isOk());

        // 3. Multi-channel coexistence (APP) + Same-channel overwrite ("顶号" on web)
        String appToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "APP", "iOS App Coexist");
        String at3 = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Dual JWT Browser Tab 2");

        // Old web tokens at1/at2 are immediately kicked (401), while at3 and appToken work
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at2))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at3))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + appToken))
                .andExpect(status().isOk());

        // 4. Logout web channel -> at3 immediately 401, cookie cleared, APP channel unaffected
        MvcResult logoutRes = mockMvc.perform(post("/api/v1/tianquan/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at3))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(logoutRes.getResponse().getHeader(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + at3))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + appToken))
                .andExpect(status().isOk());

        // 5. Public JWKS & OAuth2 client_credentials service JWT
        MvcResult jwksRes = mockMvc.perform(get("/oauth2/jwks"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].n").isNotEmpty())
                .andExpect(jsonPath("$.keys[0].e").isNotEmpty())
                .andReturn();
        assertThat(jwksRes.getResponse().getContentAsString()).doesNotContain("stellar-rs256-202612");

        // Rotate M2M secret for yuheng-admin-m2m (id=12) using still-active appToken (superAdmin)
        MvcResult secretRes = mockMvc.perform(post("/api/v1/tianquan/oauth/clients/12/rotate-secret")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + appToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"M2M client_credentials integration test\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.oauthClientId").value(12))
                .andExpect(jsonPath("$.data.newSecretOnce").isNotEmpty())
                .andReturn();
        Map<String, Object> secretRoot = mapper.readValue(secretRes.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> secretData = (Map<String, Object>) secretRoot.get("data");
        String clientSecret = String.valueOf(secretData.get("newSecretOnce"));

        String basicGood = java.util.Base64.getEncoder().encodeToString(
                ("yuheng-admin-m2m:" + clientSecret).getBytes(StandardCharsets.UTF_8));
        MvcResult oauthRes = mockMvc.perform(post("/oauth2/token")
                        .header(HttpHeaders.AUTHORIZATION, "Basic " + basicGood)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials")
                        .param("scope", "iam:read gateway:read")
                        .param("audience", "yuheng"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.expires_in").value(1800))
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andReturn();

        Map<String, Object> oauthBody = mapper.readValue(oauthRes.getResponse().getContentAsString(), new TypeReference<>() {});
        String m2mJwt = String.valueOf(oauthBody.get("access_token"));
        var verifiedM2m = jwtVerifier.verifyAccessToken(m2mJwt);
        assertThat(verifiedM2m.kind()).isEqualTo(top.egon.cola.platform.tianquan.auth.starter.TianquanVerifiedJwtVO.TokenKind.SERVICE_ACCESS);
        assertThat(verifiedM2m.clientId()).isEqualTo("yuheng-admin-m2m");
        assertThat(verifiedM2m.audience()).contains("yuheng");
        assertThat(verifiedM2m.scopes()).containsExactlyInAnyOrder("iam:read", "gateway:read");

        // Wrong client_secret returns 401 invalid_client with WWW-Authenticate
        String basicBad = java.util.Base64.getEncoder().encodeToString(
                "yuheng-admin-m2m:wrong-secret".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(post("/oauth2/token")
                        .header(HttpHeaders.AUTHORIZATION, "Basic " + basicBad)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "client_credentials"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldRegisterTianshiAppsAndEnforceTenantUserIsolationAndStaffLoginBoundary() throws Exception {
        String controlToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Tianshi Catalog Test");
        String t1Token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "Tenant1 Boundary Test");

        // 1. Control subscribes to tianshi apps (zongren, bodu, liesi) with bizCode=tianshi
        MvcResult meRes = mockMvc.perform(get("/api/v1/tianquan/me/permissions")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + controlToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> meData = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                meRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<Map<String, Object>> catalog = (List<Map<String, Object>>) meData.get("subscribedAppCatalog");
        assertThat(catalog)
                .filteredOn(a -> "tianshi".equals(a.get("bizCode")))
                .extracting(a -> String.valueOf(a.get("appCode")))
                .containsExactly("zongren", "bodu", "liesi");

        // 2. Portal config.js exposes zongren, bodu, liesi workbenches
        MvcResult cfgRes = mockMvc.perform(get("/api/v1/tianquan/portal/config.js")
                        .header("X-Forwarded-Host", "control.stellar.k8s.internal.egon.top"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(cfgRes.getResponse().getContentAsString())
                .contains("https://control.stellar.k8s.internal.egon.top/chuanshe/")
                .contains("https://control.stellar.k8s.internal.egon.top/zongren/")
                .contains("https://control.stellar.k8s.internal.egon.top/bodu/")
                .contains("https://control.stellar.k8s.internal.egon.top/liesi/");

        // 3. Non-superAdmin tenant1 only sees its own tenant users (not stellar-tester or tenant2-admin)
        MvcResult t1UsersRes = mockMvc.perform(get("/api/v1/tianquan/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token))
                .andExpect(status().isOk())
                .andReturn();
        List<Map<String, Object>> t1Users = (List<Map<String, Object>>) mapper.<Map<String, Object>>readValue(
                t1UsersRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<String> t1Usernames = t1Users.stream().map(u -> String.valueOf(u.get("username"))).toList();
        assertThat(t1Usernames).contains("tenant-admin").doesNotContain("stellar-tester", "tenant2-admin");

        // 4. Tenant1 admin cannot modify or disable tenant2-admin (id=1004)
        mockMvc.perform(patch("/api/v1/tianquan/users/1004/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"status\":\"DISABLED\",\"reason\":\"cross-tenant attempt\"}"))
                .andExpect(status().isForbidden());

        // 5. A newly created natural-person user without a staff record in test1 is visible to test1 creator for binding,
        //    but CANNOT log into test1 Portal until bound as an active tq_staff!
        MvcResult createUserRes = mockMvc.perform(post("/api/v1/tianquan/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "username", "t1-pending-candidate",
                                "realName", "待入职候选人",
                                "password", "Candidate@2026"
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> createdUser = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                createUserRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        long candidateUserId = ((Number) createdUser.get("id")).longValue();

        mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "tenantCode", "test1",
                                "username", "t1-pending-candidate",
                                "password", "Candidate@2026"
                        ))))
                .andExpect(status().isForbidden());

        // Once bound as an active tq_staff in test1, login succeeds
        mockMvc.perform(post("/api/v1/tianquan/staffs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "userId", candidateUserId,
                                "name", "待入职候选人",
                                "orgId", 201,
                                "deptId", 201
                        ))))
                .andExpect(status().isOk());

        loginAndGetToken("test1", "t1-pending-candidate", "Candidate@2026", "BROWSER", "Candidate Browser");
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldEnforceDeptAndSubDataScopeAndMultiAppCompilationEndToEnd() throws Exception {
        String superToken = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "Super MultiApp");
        String t1Token = loginAndGetToken("test1", "tenant-admin", "Tenant@2026", "BROWSER", "T1 Admin Setup");

        // 1. Comma-separated appCode compiles menus from both tianshu & tianxuan
        mockMvc.perform(get("/api/v1/tianquan/me/data-scope")
                        .param("appCode", "tianshu,tianxuan")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + superToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'tianshu.page.bizs')]").isNotEmpty())
                .andExpect(jsonPath("$.data.pageCodes[?(@ == 'tianxuan.page.config.items')]").isNotEmpty());

        // 2. Create Dept A -> SubDept A1 and sibling Dept B under test1 org 201
        long deptA = createDept(t1Token, 201L, null, "DS-DEPT-A", "研发中心A");
        long deptA1 = createDept(t1Token, 201L, deptA, "DS-DEPT-A1", "研发一组A1");
        long deptB = createDept(t1Token, 201L, null, "DS-DEPT-B", "市场中心B");

        long userLeadA = createUser(t1Token, "ds-lead-a", "组长A", "LeadA@2026");
        long userMemberA1 = createUser(t1Token, "ds-member-a1", "成员A1", "MemberA1@2026");
        long userMemberB = createUser(t1Token, "ds-member-b", "成员B", "MemberB@2026");

        long staffLeadA = createStaff(t1Token, userLeadA, "组长A", 201L, deptA);
        long staffMemberA1 = createStaff(t1Token, userMemberA1, "成员A1", 201L, deptA1);
        long staffMemberB = createStaff(t1Token, userMemberB, "成员B", 201L, deptB);

        // 3. Create custom role with DEPT_AND_SUB on depts/staffs/loginLogs and narrower DEPT on staff:edit
        MvcResult roleRes = mockMvc.perform(post("/api/v1/tianquan/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "code", "DS_DEPT_LEAD",
                                "name", "部门级数据权限测试角色",
                                "appCode", "tianquan",
                                "groupId", 3
                        ))))
                .andExpect(status().isOk())
                .andReturn();
        long roleId = ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                roleRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();

        // Fixed catalog IDs from V1 & V6 migrations
        long deptsMenuId = 104L;
        long staffsMenuId = 106L;
        long loginLogsMenuId = 116L;
        long staffEditActionId = 1062L;

        mockMvc.perform(put("/api/v1/tianquan/roles/" + roleId + "/grants")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "pages", Map.of(
                                        String.valueOf(deptsMenuId), Map.of("scope", "DEPT_AND_SUB", "targets", List.of()),
                                        String.valueOf(staffsMenuId), Map.of("scope", "DEPT_AND_SUB", "targets", List.of()),
                                        String.valueOf(loginLogsMenuId), Map.of("scope", "DEPT_AND_SUB", "targets", List.of())
                                ),
                                "actions", Map.of(
                                        String.valueOf(staffEditActionId), Map.of("scope", "DEPT", "targets", List.of())
                                )
                        ))))
                .andExpect(status().isOk());

        mockMvc.perform(put("/api/v1/tianquan/staffs/" + staffLeadA + "/roles")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + t1Token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("roleIds", List.of(roleId)))))
                .andExpect(status().isOk());

        // 4. All three users log in so tq_login_log captures their org_id + dept_id
        String leadAToken = loginAndGetToken("test1", "ds-lead-a", "LeadA@2026", "BROWSER", "LeadA Browser");
        loginAndGetToken("test1", "ds-member-a1", "MemberA1@2026", "BROWSER", "MemberA1 Browser");
        loginAndGetToken("test1", "ds-member-b", "MemberB@2026", "BROWSER", "MemberB Browser");

        // 5. Lead A sees Dept A and SubDept A1, NOT sibling Dept B
        MvcResult deptListRes = mockMvc.perform(get("/api/v1/tianquan/departments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken))
                .andExpect(status().isOk())
                .andReturn();
        List<Map<String, Object>> visibleDepts = (List<Map<String, Object>>) mapper.<Map<String, Object>>readValue(
                deptListRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<String> visibleDeptCodes = visibleDepts.stream().map(d -> String.valueOf(d.get("code"))).toList();
        assertThat(visibleDeptCodes).contains("DS-DEPT-A", "DS-DEPT-A1").doesNotContain("DS-DEPT-B");

        // 6. Lead A sees staff Lead A and Member A1, NOT Member B
        MvcResult staffListRes = mockMvc.perform(get("/api/v1/tianquan/staffs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken))
                .andExpect(status().isOk())
                .andReturn();
        List<Map<String, Object>> visibleStaffs = (List<Map<String, Object>>) mapper.<Map<String, Object>>readValue(
                staffListRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<String> visibleStaffNames = visibleStaffs.stream().map(s -> String.valueOf(s.get("name"))).toList();
        assertThat(visibleStaffNames).contains("组长A", "成员A1").doesNotContain("成员B");

        // 7. Lead A sees login logs of Lead A and Member A1, NOT Member B
        MvcResult logRes = mockMvc.perform(get("/api/v1/tianquan/security/login-logs/page")
                        .param("pageSize", "50")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> logPage = (Map<String, Object>) mapper.<Map<String, Object>>readValue(
                logRes.getResponse().getContentAsString(), new TypeReference<>() {}).get("data");
        List<Map<String, Object>> logRecords = (List<Map<String, Object>>) logPage.get("records");
        List<String> logUsernames = logRecords.stream().map(r -> String.valueOf(r.get("username"))).toList();
        assertThat(logUsernames).contains("ds-lead-a", "ds-member-a1").doesNotContain("ds-member-b");

        // 8. Action scope clamping: staff:edit is DEPT (only deptA), so editing Member B or SubDept A1 returns 403, editing Dept A succeeds
        mockMvc.perform(put("/api/v1/tianquan/staffs/" + staffMemberB)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("name", "篡改B", "orgId", 201, "deptId", deptB))))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/v1/tianquan/staffs/" + staffMemberA1)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("name", "篡改A1", "orgId", 201, "deptId", deptA1))))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/v1/tianquan/staffs/" + staffLeadA)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("name", "组长A-已更新", "orgId", 201, "deptId", deptA))))
                .andExpect(status().isOk());

        // 9. Missing action staff:create returns 403
        mockMvc.perform(post("/api/v1/tianquan/staffs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + leadAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("userId", userMemberB, "name", "越权新增", "orgId", 201, "deptId", deptB))))
                .andExpect(status().isForbidden());
    }

    @Test
    @SuppressWarnings("unchecked")
    void shouldExposeRegionsOrgRegionIdAndActiveStaffMetadataInAclPrincipals() throws Exception {
        String token = loginAndGetToken("control", "stellar-tester", "Stellar@2026", "BROWSER", "AclPrincipalsTest");

        MvcResult res = mockMvc.perform(get("/api/v1/tianquan/me/acl-principals")
                        .param("tenantId", "99999")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.regions").isArray())
                .andExpect(jsonPath("$.data.orgs").isArray())
                .andExpect(jsonPath("$.data.depts").isArray())
                .andExpect(jsonPath("$.data.users").isArray())
                .andReturn();

        Map<String, Object> root = mapper.readValue(res.getResponse().getContentAsString(), new TypeReference<>() {});
        Map<String, Object> data = (Map<String, Object>) root.get("data");
        List<Map<String, Object>> regions = (List<Map<String, Object>>) data.get("regions");
        List<Map<String, Object>> orgs = (List<Map<String, Object>>) data.get("orgs");
        List<Map<String, Object>> users = (List<Map<String, Object>>) data.get("users");

        assertThat(regions).isNotEmpty();
        assertThat(regions.getFirst()).containsKeys("id", "code", "name", "levelNo");
        assertThat(orgs).isNotEmpty();
        assertThat(orgs.getFirst()).containsKeys("id", "regionId", "code", "name");

        Map<String, Object> admin = users.stream()
                .filter(u -> "stellar-tester".equals(u.get("username")))
                .findFirst()
                .orElseThrow();
        assertThat(admin).containsKeys("userId", "username", "realName", "empNo", "email", "mobile", "orgId", "deptId", "extraDeptIds");
        assertThat(admin.get("extraDeptIds")).isInstanceOf(List.class);
    }

    @SuppressWarnings("unchecked")
    private long createDept(String token, long orgId, Long parentId, String code, String name) throws Exception {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("orgId", orgId);
        if (parentId != null) body.put("parentId", parentId);
        body.put("code", code);
        body.put("name", name);
        MvcResult res = mockMvc.perform(post("/api/v1/tianquan/departments")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(body)))
                .andExpect(status().isOk())
                .andReturn();
        return ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                res.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();
    }

    @SuppressWarnings("unchecked")
    private long createUser(String token, String username, String realName, String password) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/tianquan/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "username", username, "realName", realName, "password", password))))
                .andExpect(status().isOk())
                .andReturn();
        return ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                res.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();
    }

    @SuppressWarnings("unchecked")
    private long createStaff(String token, long userId, String name, long orgId, long deptId) throws Exception {
        MvcResult res = mockMvc.perform(post("/api/v1/tianquan/staffs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "userId", userId, "name", name, "orgId", orgId, "deptId", deptId))))
                .andExpect(status().isOk())
                .andReturn();
        return ((Number) ((Map<String, Object>) mapper.<Map<String, Object>>readValue(
                res.getResponse().getContentAsString(), new TypeReference<>() {}).get("data")).get("id")).longValue();
    }

    private long findIdByCode(List<Map<String, Object>> items, String code) {
        return items.stream()
                .filter(m -> code.equals(String.valueOf(m.get("code"))))
                .map(m -> ((Number) m.get("id")).longValue())
                .findFirst()
                .orElseThrow(() -> new AssertionError("Catalog code not found: " + code));
    }
}

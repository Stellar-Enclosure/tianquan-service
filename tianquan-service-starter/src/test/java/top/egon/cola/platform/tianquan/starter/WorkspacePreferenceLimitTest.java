package top.egon.cola.platform.tianquan.starter;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class WorkspacePreferenceLimitTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbc;

    private final ObjectMapper mapper = new ObjectMapper();

    private String loginAsTenant1Admin() throws Exception {
        String body = mapper.writeValueAsString(Map.of(
                "tenantCode", "test1",
                "username", "tenant-admin",
                "password", "Tenant@2026",
                "channel", "BROWSER",
                "platform", "Workspace Limit Test"
        ));
        MvcResult res = mockMvc.perform(post("/api/v1/tianquan/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andReturn();
        Map<String, Object> root = mapper.readValue(res.getResponse().getContentAsString(), new TypeReference<>() {});
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) root.get("data");
        return String.valueOf(data.get("accessToken"));
    }

    @Test
    void shouldCapFavoritesAndRecentsAt12AndEvictOldestOn13th() throws Exception {
        String token = loginAsTenant1Admin();
        jdbc.update("DELETE FROM tq_user_page_star WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
        jdbc.update("DELETE FROM tq_user_page_recent WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");

        try {
            for (int i = 1; i <= 13; i++) {
                mockMvc.perform(post("/api/v1/tianquan/me/favorites")
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(mapper.writeValueAsString(Map.of(
                                        "pageUrl", "/xingyuan/tianquan/iam/fav-" + i,
                                        "appCode", "tianquan",
                                        "pageCode", "tianquan.page.fav" + i,
                                        "pageTitle", "收藏页-" + i,
                                        "groupLabel", "组织与用户"
                                ))))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.data.length()").value(Math.min(i, 12)));

                mockMvc.perform(post("/api/v1/tianquan/me/recents")
                                .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                                .contentType(MediaType.APPLICATION_JSON)
                                .content(mapper.writeValueAsString(Map.of(
                                        "pageUrl", "/xingyuan/tianquan/iam/rec-" + i,
                                        "appCode", "tianquan",
                                        "pageCode", "tianquan.page.rec" + i,
                                        "pageTitle", "最近页-" + i,
                                        "groupLabel", "组织与用户"
                                ))))
                        .andExpect(status().isOk())
                        .andExpect(jsonPath("$.data.length()").value(Math.min(i, 12)));
            }

            mockMvc.perform(get("/api/v1/tianquan/me/workspace")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.favorites.length()").value(12))
                    .andExpect(jsonPath("$.data.favorites[0].pageUrl").value("/xingyuan/tianquan/iam/fav-2"))
                    .andExpect(jsonPath("$.data.favorites[11].pageUrl").value("/xingyuan/tianquan/iam/fav-13"))
                    .andExpect(jsonPath("$.data.recents.length()").value(12))
                    .andExpect(jsonPath("$.data.recents[0].pageUrl").value("/xingyuan/tianquan/iam/rec-13"))
                    .andExpect(jsonPath("$.data.recents[11].pageUrl").value("/xingyuan/tianquan/iam/rec-2"));
        } finally {
            jdbc.update("DELETE FROM tq_user_page_star WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
            jdbc.update("DELETE FROM tq_user_page_recent WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
        }
    }

    @Test
    void shouldAllowStarringAndRecordingWorkbenchUrls() throws Exception {
        String token = loginAsTenant1Admin();
        jdbc.update("DELETE FROM tq_user_page_star WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
        jdbc.update("DELETE FROM tq_user_page_recent WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");

        try {
            mockMvc.perform(post("/api/v1/tianquan/me/favorites")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(mapper.writeValueAsString(Map.of(
                                    "pageUrl", "/xingyuan/tianquan/workbench",
                                    "appCode", "tianquan",
                                    "pageCode", "tianquan.workbench",
                                    "pageTitle", "天权",
                                    "groupLabel", "应用工作台"
                            ))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.length()").value(1))
                    .andExpect(jsonPath("$.data[0].pageUrl").value("/xingyuan/tianquan/workbench"));

            mockMvc.perform(post("/api/v1/tianquan/me/recents")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(mapper.writeValueAsString(Map.of(
                                    "pageUrl", "/xingyuan/tianquan/workbench",
                                    "appCode", "tianquan",
                                    "pageCode", "tianquan.workbench",
                                    "pageTitle", "天权",
                                    "groupLabel", "应用工作台"
                            ))))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.length()").value(1))
                    .andExpect(jsonPath("$.data[0].pageUrl").value("/xingyuan/tianquan/workbench"))
                    .andExpect(jsonPath("$.data[0].pageTitle").value("天权"));
        } finally {
            jdbc.update("DELETE FROM tq_user_page_star WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
            jdbc.update("DELETE FROM tq_user_page_recent WHERE tenant_id = (SELECT id FROM tq_tenant WHERE code = 'test1')");
        }
    }
}

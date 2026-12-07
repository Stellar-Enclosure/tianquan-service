package top.egon.cola.platform.tianquan.server.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import top.egon.cola.platform.tianquan.contract.TianquanMePermissionsResponse;
import top.egon.cola.platform.tianquan.core.TianquanScopeCompiler;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.DataScopeDecision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.Decision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.jianshen.starter.security.CurrentRbac3User;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3UserDetails;
import top.egon.cola.platform.tianquan.server.security.TianquanSecurityConfiguration;
import top.egon.cola.platform.tianquan.shoubing.contract.AuthenticationContext;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TianquanMePermissionsControllerTest {

    @Test
    void returnsUnifiedMenusPermissionsAndDataScopesInOneShot() throws Exception {
        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(TianquanSecurityConfiguration.class, TestWebConfig.class, TianquanMePermissionsController.class);
        context.refresh();
        try {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                    .apply(springSecurity())
                    .build();

            Instant now = Instant.parse("2026-12-06T12:00:00Z");
            IdentityPrincipal identity = new IdentityPrincipal(
                    "sub-alice",
                    "1001",
                    "jti-42",
                    Set.of("urn:stellar:app:tianquan"),
                    now,
                    now.plusSeconds(600),
                    AuthenticationContext.of("PASSWORD", now)
            );
            DataScopeDecision userReadScope = new DataScopeDecision(
                    Decision.ALLOW,
                    "SCOPE_TENANT_ALL",
                    "1001",
                    "sub-alice",
                    "tianquan:user:read",
                    "TENANT_ALL",
                    true,
                    Set.of(),
                    false,
                    Set.of(),
                    false,
                    Set.of(),
                    false,
                    null,
                    "3",
                    1L,
                    5L,
                    9L,
                    List.of("ev-1"),
                    now
            );
            SystemAuthorizationSnapshot snapshot = new SystemAuthorizationSnapshot(
                    "1001",
                    "sub-alice",
                    "u-2001",
                    "tianquan",
                    5L,
                    9L,
                    List.of("role-admin"),
                    Set.of("tianquan:user:read", "tianquan:user:create", "tianquan:role:read"),
                    Map.of("tianquan:user:read", userReadScope),
                    Map.of(),
                    "sha256:snap",
                    now,
                    now.plusSeconds(600)
            );
            Rbac3UserDetails details = new Rbac3UserDetails(identity, snapshot);
            Authentication auth = UsernamePasswordAuthenticationToken.authenticated(
                    details,
                    "N/A",
                    details.getAuthorities()
            );

            String body = mvc.perform(get("/api/v1/tianquan/me/permissions")
                            .with(authentication(auth)))
                    .andExpect(status().isOk())
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                    .andReturn()
                    .getResponse()
                    .getContentAsString();

            ObjectMapper mapper = new ObjectMapper().findAndRegisterModules();
            TianquanMePermissionsResponse response = mapper.readValue(body, TianquanMePermissionsResponse.class);

            assertThat(response.tenantId()).isEqualTo("1001");
            assertThat(response.subject()).isEqualTo("sub-alice");
            assertThat(response.userId()).isEqualTo("u-2001");
            assertThat(response.appCode()).isEqualTo("tianquan");
            assertThat(response.authVersion()).isEqualTo(5L);
            assertThat(response.policyVersion()).isEqualTo(9L);
            assertThat(response.permCodes()).containsExactly(
                    "tianquan:role:read",
                    "tianquan:user:create",
                    "tianquan:user:read"
            );
            assertThat(response.menus()).extracting("code").containsExactly("tianquan-users", "tianquan-roles");
            assertThat(response.menus().getFirst().actions()).containsExactly("tianquan:user:create");
            assertThat(response.dataScopes()).containsKey("tianquan:user:read");
        } finally {
            SecurityContextHolder.clearContext();
            context.close();
        }
    }

    @Test
    void rejectsUnauthenticatedRequestWith401JsonAndNoStore() throws Exception {
        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(TianquanSecurityConfiguration.class, TestWebConfig.class, TianquanMePermissionsController.class);
        context.refresh();
        try {
            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                    .apply(springSecurity())
                    .build();

            var response = mvc.perform(get("/api/v1/tianquan/me/permissions"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                    .andReturn()
                    .getResponse();

            assertThat(response.getContentAsString()).contains("AUTHENTICATION_REQUIRED");
            assertThat(response.getHeader(HttpHeaders.LOCATION)).isNull();
        } finally {
            context.close();
        }
    }

    @Configuration
    @EnableWebMvc
    static class TestWebConfig {
        @Bean
        TianquanScopeCompiler tianquanScopeCompiler() {
            return new TianquanScopeCompiler();
        }

        @Bean
        CurrentRbac3User currentRbac3User() {
            return new CurrentRbac3User();
        }

        @Bean
        TianquanMenuCatalogProvider tianquanMenuCatalogProvider() {
            return TianquanMenuCatalogProvider.defaultCatalog();
        }
    }
}

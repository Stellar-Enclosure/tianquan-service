package top.egon.cola.platform.tianquan.server.security;

import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class TianquanSecurityConfigurationTest {

    @Test
    void declaresThreeExplicitlyOrderedSecurityFilterChains() throws Exception {
        Method oauth2 = TianquanSecurityConfiguration.class.getMethod(
                "oauth2SecurityFilterChain",
                org.springframework.security.config.annotation.web.builders.HttpSecurity.class
        );
        Method internal = TianquanSecurityConfiguration.class.getMethod(
                "internalSecurityFilterChain",
                org.springframework.security.config.annotation.web.builders.HttpSecurity.class
        );
        Method api = TianquanSecurityConfiguration.class.getMethod(
                "unifiedApiSecurityFilterChain",
                org.springframework.security.config.annotation.web.builders.HttpSecurity.class
        );

        assertThat(AnnotationUtils.findAnnotation(oauth2, Order.class).value()).isEqualTo(1);
        assertThat(AnnotationUtils.findAnnotation(internal, Order.class).value()).isEqualTo(2);
        assertThat(AnnotationUtils.findAnnotation(api, Order.class).value()).isEqualTo(3);

        var context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(TianquanSecurityConfiguration.class, StubEndpointsConfig.class);
        context.refresh();
        try {
            Map<String, SecurityFilterChain> chains = context.getBeansOfType(SecurityFilterChain.class);
            assertThat(chains.keySet()).containsExactlyInAnyOrder(
                    "oauth2SecurityFilterChain",
                    "internalSecurityFilterChain",
                    "unifiedApiSecurityFilterChain"
            );

            MockMvc mvc = MockMvcBuilders.webAppContextSetup(context)
                    .apply(springSecurity())
                    .build();

            // Order(1): OAuth2 / OIDC public discovery & JWKS endpoints are permitted
            mvc.perform(get("/.well-known/openid-configuration")).andExpect(status().isOk());
            mvc.perform(get("/oauth2/jwks")).andExpect(status().isOk());

            // Order(2): Internal endpoints require authentication and return 401 JSON without redirect
            mvc.perform(post("/internal/v1/catalog/sync"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));
            mvc.perform(post("/internal/v1/catalog/sync").with(user("service-tianshu")))
                    .andExpect(status().isOk());

            // Order(3): Unified API & legacy compatibility endpoints require authentication
            for (String path : List.of(
                    "/api/v1/tianquan/ping",
                    "/api/v1/identity/ping",
                    "/api/v1/authorization/ping",
                    "/api/v1/roles/ping",
                    "/api/v1/users/ping"
            )) {
                mvc.perform(get(path))
                        .andExpect(status().isUnauthorized())
                        .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));
                mvc.perform(get(path).with(user("alice")))
                        .andExpect(status().isOk());
            }
        } finally {
            context.close();
        }
    }

    @Configuration
    @EnableWebMvc
    static class StubEndpointsConfig {
        @Bean
        StubController stubController() {
            return new StubController();
        }
    }

    @RestController
    static class StubController {
        @GetMapping("/.well-known/openid-configuration")
        String discovery() {
            return "ok";
        }

        @GetMapping("/oauth2/jwks")
        String jwks() {
            return "ok";
        }

        @PostMapping("/internal/v1/catalog/sync")
        String catalogSync() {
            return "ok";
        }

        @GetMapping({
                "/api/v1/tianquan/ping",
                "/api/v1/identity/ping",
                "/api/v1/authorization/ping",
                "/api/v1/roles/ping",
                "/api/v1/users/ping"
        })
        String apiPing() {
            return "ok";
        }
    }
}

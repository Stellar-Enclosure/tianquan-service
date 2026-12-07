package top.egon.cola.platform.tianquan.server.security;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.tenant.controller.filter.TenantContextFilter;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3BearerAuthenticationFilter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpBearerAuthenticationFilter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpSecurityObservationFilter;

import java.nio.charset.StandardCharsets;

/**
 * Security filter chain configuration for the unified Tianquan IAM server with 3 explicitly
 * {@code @Order}-separated chains:
 * <ol>
 *     <li>{@code @Order(1)} OAuth2/OIDC endpoints ({@code /oauth2/**}, {@code /.well-known/**}, {@code /login/**}, {@code /logout})</li>
 *     <li>{@code @Order(2)} Internal service endpoints ({@code /internal/v1/**})</li>
 *     <li>{@code @Order(3)} Unified IAM API ({@code /api/v1/tianquan/**}) and legacy compatibility paths</li>
 * </ol>
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class TianquanSecurityConfiguration {

    private final IdpBearerAuthenticationFilter idpFilter;
    private final Rbac3BearerAuthenticationFilter rbac3Filter;
    private final IdpSecurityObservationFilter observationFilter;
    private final TenantContextFilter tenantContextFilter;

    public TianquanSecurityConfiguration() {
        this.idpFilter = null;
        this.rbac3Filter = null;
        this.observationFilter = null;
        this.tenantContextFilter = null;
    }

    @Autowired
    public TianquanSecurityConfiguration(
            ObjectProvider<IdpBearerAuthenticationFilter> idpFilters,
            ObjectProvider<Rbac3BearerAuthenticationFilter> rbac3Filters,
            ObjectProvider<IdpSecurityObservationFilter> observations,
            ObjectProvider<TenantContextFilter> tenantFilters
    ) {
        this.idpFilter = idpFilters.getIfAvailable();
        this.rbac3Filter = rbac3Filters.getIfAvailable();
        this.observationFilter = observations.getIfAvailable();
        this.tenantContextFilter = tenantFilters.getIfAvailable();
    }

    @Bean
    @Order(1)
    public SecurityFilterChain oauth2SecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/oauth2/**", "/.well-known/**", "/login/**", "/logout")
                .csrf(csrf -> csrf.ignoringRequestMatchers("/oauth2/**"))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/.well-known/**", "/oauth2/jwks", "/oauth2/token", "/login/**", "/logout")
                        .permitAll()
                        .anyRequest().authenticated()
                )
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(unauthorizedJsonEntryPoint())
                        .accessDeniedHandler(forbiddenJsonAccessDeniedHandler())
                );
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain internalSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher("/internal/v1/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(unauthorizedJsonEntryPoint())
                        .accessDeniedHandler(forbiddenJsonAccessDeniedHandler())
                );
        attachBearerFilters(http, false);
        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain unifiedApiSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .securityMatcher(
                        "/api/v1/tianquan/**",
                        "/api/v1/identity/**",
                        "/api/v1/authorization/**",
                        "/api/v1/roles/**",
                        "/api/v1/users/**"
                )
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(unauthorizedJsonEntryPoint())
                        .accessDeniedHandler(forbiddenJsonAccessDeniedHandler())
                );
        attachBearerFilters(http, true);
        return http.build();
    }

    private void attachBearerFilters(HttpSecurity http, boolean includeRbac3) {
        if (idpFilter != null) {
            http.addFilterBefore(idpFilter, AnonymousAuthenticationFilter.class);
            if (observationFilter != null) {
                http.addFilterBefore(observationFilter, IdpBearerAuthenticationFilter.class);
            }
            if (includeRbac3 && rbac3Filter != null) {
                http.addFilterAfter(rbac3Filter, IdpBearerAuthenticationFilter.class);
            }
        } else if (observationFilter != null) {
            http.addFilterBefore(observationFilter, AnonymousAuthenticationFilter.class);
        }
        if (tenantContextFilter != null) {
            http.addFilterAfter(tenantContextFilter, AuthorizationFilter.class);
        }
    }

    private AuthenticationEntryPoint unauthorizedJsonEntryPoint() {
        return (request, response, authException) -> {
            response.setStatus(HttpStatus.UNAUTHORIZED.value());
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(
                    "{\"code\":\"AUTHENTICATION_REQUIRED\",\"message\":\"Tianquan authentication is required\"}"
            );
        };
    }

    private AccessDeniedHandler forbiddenJsonAccessDeniedHandler() {
        return (request, response, accessDeniedException) -> {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.getWriter().write(
                    "{\"code\":\"AUTHORIZATION_DENIED\",\"message\":\"Tianquan access denied\"}"
            );
        };
    }
}

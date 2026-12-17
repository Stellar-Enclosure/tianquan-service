package top.egon.cola.platform.tianquan.adapter.security;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.filter.OncePerRequestFilter;
import top.egon.cola.platform.tianquan.application.AuthApplicationService;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class TianquanSecurityConfiguration {

    @Bean
    public SecurityFilterChain tianquanSecurityFilterChain(HttpSecurity http, AuthApplicationService authService) throws Exception {
        http
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR, DispatcherType.FORWARD).permitAll()
                        .requestMatchers(
                                "/error",
                                "/api/v1/tianquan/auth/resolve-tenant",
                                "/api/v1/tianquan/auth/login",
                                "/api/v1/tianquan/auth/refresh",
                                "/api/v1/tianquan/auth/logout",
                                "/api/v1/tianquan/oauth2/token",
                                "/api/v1/tianquan/oauth2/jwks",
                                "/api/v1/tianquan/portal/config.js",
                                "/api/v1/tianquan/security/jwks",
                                "/oauth2/token",
                                "/oauth2/jwks",
                                "/.well-known/**",
                                "/actuator/health/**",
                                "/actuator/info",
                                "/actuator/prometheus"
                        ).permitAll()
                        .anyRequest().authenticated()
                )
                .addFilterBefore(new BearerSessionFilter(authService), UsernamePasswordAuthenticationFilter.class)
                .exceptionHandling(ex -> ex.authenticationEntryPoint((req, resp, e) -> {
                    resp.setStatus(HttpStatus.UNAUTHORIZED.value());
                    resp.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                    resp.setCharacterEncoding(StandardCharsets.UTF_8.name());
                    resp.setContentType(MediaType.APPLICATION_JSON_VALUE);
                    resp.getWriter().write("{\"success\":false,\"code\":401,\"message\":\"请先登录天权统一身份中心\"}");
                }));
        return http.build();
    }

    static class BearerSessionFilter extends OncePerRequestFilter {
        private final AuthApplicationService authService;

        BearerSessionFilter(AuthApplicationService authService) {
            this.authService = authService;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest req, HttpServletResponse resp, FilterChain chain)
                throws ServletException, IOException {
            String header = req.getHeader(HttpHeaders.AUTHORIZATION);
            if (header != null && header.startsWith("Bearer ")) {
                String token = header.substring(7).trim();
                ActorContext actor = authService.resolveByToken(token);
                if (actor != null) {
                    var authorities = actor.superAdmin()
                            ? List.of(new SimpleGrantedAuthority("ROLE_SUPER_ADMIN"), new SimpleGrantedAuthority("ROLE_USER"))
                            : List.of(new SimpleGrantedAuthority("ROLE_USER"));
                    var auth = UsernamePasswordAuthenticationToken.authenticated(actor, token, authorities);
                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            }
            chain.doFilter(req, resp);
        }
    }
}

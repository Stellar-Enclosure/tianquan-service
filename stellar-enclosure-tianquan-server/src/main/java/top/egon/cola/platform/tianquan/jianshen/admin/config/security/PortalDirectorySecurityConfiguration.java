package top.egon.cola.platform.tianquan.jianshen.admin.config.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryDeploymentPolicy;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryEndpoint;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryMetadata;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryProperties;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryService;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpAuthenticationToken;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpBearerAuthenticationFilter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpEndpointAuthenticationPolicy;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpJwtVerifier;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpSecurityObservationFilter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TenantIssuerAuthenticationManagerComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedPrincipalConverter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.impl.DatabaseOAuthRevocationReader;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressPrincipalGuard;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;

@Slf4j
@Configuration(value = "portalDirectorySecurityConfiguration", proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.portal-directory", name = "enabled", havingValue = "true")
@EnableConfigurationProperties(PortalDirectoryProperties.class)
public class PortalDirectorySecurityConfiguration {
    @Bean("portalDirectorySecurityFilterChain")
    @Order(-14)
    SecurityFilterChain portalDirectorySecurityFilterChain(HttpSecurity http, PortalDirectoryProperties properties,
            PortalDirectoryDeploymentPolicy deployment, PortalDirectoryService directory,
            @Qualifier("idpClock") Clock clock,
            @Qualifier("tenantIssuerAuthenticationManagerComponent") TenantIssuerAuthenticationManagerComponent issuers,
            @Qualifier("identityAuthorityClientResolver") IdentityAuthorityClientResolver authority,
            @Qualifier("verifiedPrincipalConverter") VerifiedPrincipalConverter converter,
            @Qualifier("idpObservedVerificationComponent") IdpObservedVerificationComponent observations,
            @Qualifier("jacksonObjectMapper") ObjectMapper mapper) throws Exception {
        // The receiver is local to this chain. Other Jianshen APIs keep the Jianshen resource verifier.
        var verifier = IdpJwtVerifier.createDatabaseConfigured(properties.resource(), clock, issuers,
                new DatabaseOAuthRevocationReader(authority, properties.resource()), converter, observations);
        return chain(http, properties, new IdpBearerAuthenticationFilter(verifier, mapper),
                new IdpSecurityObservationFilter(observations, new IdpEndpointAuthenticationPolicy()),
                new PortalDirectoryEndpoint(deployment, directory, mapper), mapper);
    }

    static SecurityFilterChain chain(HttpSecurity http, PortalDirectoryProperties properties,
            IdpBearerAuthenticationFilter bearer, IdpSecurityObservationFilter observations,
            PortalDirectoryEndpoint endpoint, ObjectMapper mapper) throws Exception {
        http.addFilterBefore(bearer, AnonymousAuthenticationFilter.class)
                .addFilterBefore(observations, IdpBearerAuthenticationFilter.class)
                .addFilterAfter(endpoint, AuthorizationFilter.class);
        return http.securityMatcher(PortalDirectoryMetadata.PATH)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers(HttpMethod.GET, PortalDirectoryMetadata.PATH)
                        .access((authentication, request) -> new AuthorizationDecision(
                                allowed(authentication.get(), properties, request.getRequest())))
                        .anyRequest().denyAll())
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint((request, response, failure) ->
                                Rbac3AdminSecurityConfiguration.authenticationFailure(request, response, mapper))
                        .accessDeniedHandler((request, response, failure) ->
                                Rbac3AdminSecurityConfiguration.authorizationFailure(request, response, mapper)))
                .build();
    }

    private static boolean allowed(Authentication authentication, PortalDirectoryProperties properties,
            HttpServletRequest request) {
        return authentication instanceof IdpAuthenticationToken token
                && token.isAuthenticated()
                && token.getPrincipal() instanceof IdentityPrincipal identity
                && TenantIngressRequestContextVO.find(request)
                        .map(ingress -> "portal".equals(ingress.appCode())
                                && TenantIngressPrincipalGuard.allows(ingress, identity.tenantId(),
                                        token.verifiedIssuer(), identity.audience()))
                        .orElseGet(() -> properties.issuer().equals(token.verifiedIssuer())
                                && properties.tenantId().equals(identity.tenantId())
                                && identity.audience().equals(Set.of(properties.resource().toASCIIString())))
                && token.getAuthorities().stream().anyMatch(authority -> "SCOPE_portal:entry".equals(authority.getAuthority()));
    }
}

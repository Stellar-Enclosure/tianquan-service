package top.egon.cola.platform.tianquan.jianshen.admin.config.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.web.client.RestClient;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.controller.AuthorizationProvisionController;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionProperties;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpAuthenticationToken;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpBearerAuthenticationFilter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpSecurityObservationFilter;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Optional;

@Slf4j
@Configuration(value = "authorizationProvisionSecurityConfiguration", proxyBeanMethods = false)
@EnableConfigurationProperties(AuthorizationProvisionProperties.class)
public class AuthorizationProvisionSecurityConfiguration {

    @Bean("authorizationProvisionSecurityChain")
    @Order(-20)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    SecurityFilterChain authorizationProvisionSecurityChain(HttpSecurity http, AuthorizationProvisionProperties properties,
            @Qualifier("idpBearerAuthenticationFilter") IdpBearerAuthenticationFilter authentication,
            @Qualifier("idpSecurityObservationFilter") ObjectProvider<IdpSecurityObservationFilter> observations,
            @Qualifier("jacksonObjectMapper") ObjectMapper mapper) throws Exception {
        http.securityMatcher(AuthorizationProvisionController.PATH)
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .securityContext(context -> context.securityContextRepository(new NullSecurityContextRepository()))
                .requestCache(cache -> cache.requestCache(new NullRequestCache()))
                .authorizeHttpRequests(authorize -> authorize.anyRequest().access((supplier, context) ->
                        new AuthorizationDecision(AuthorizationProvisionConnectorConfiguration.isOwnerTransport(context.getRequest())
                                && caller(supplier.get(), properties).isPresent())))
                .addFilterBefore(authentication, AnonymousAuthenticationFilter.class)
                .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint((request, response, failure) ->
                                Rbac3AdminSecurityConfiguration.authenticationFailure(request, response, mapper))
                        .accessDeniedHandler((request, response, failure) ->
                                Rbac3AdminSecurityConfiguration.authorizationFailure(request, response, mapper)));
        var observation = observations.getIfAvailable();
        if (observation != null) http.addFilterBefore(observation, IdpBearerAuthenticationFilter.class);
        return http.build();
    }

    @Bean("authorizationIdentityProofRestClient")
    RestClient authorizationIdentityProofRestClient() {
        var timeout = Duration.ofSeconds(3);
        var client = HttpClient.newBuilder().connectTimeout(timeout).followRedirects(HttpClient.Redirect.NEVER).build();
        var factory = new JdkClientHttpRequestFactory(client);
        factory.setReadTimeout(timeout);
        return RestClient.builder().requestFactory(factory).build();
    }

    public static Optional<ServiceIdentityPrincipal> caller(Authentication authentication, AuthorizationProvisionProperties properties) {
        if (!(authentication instanceof IdpAuthenticationToken token) || !token.isAuthenticated()
                || !(token.getPrincipal() instanceof ServiceIdentityPrincipal principal)) {
            return Optional.empty();
        }
        var binding = properties.environments().get(principal.sourceEnvironment());
        return binding != null && binding.caller().allows(token.verifiedIssuer(), principal)
                ? Optional.of(principal) : Optional.empty();
    }
}

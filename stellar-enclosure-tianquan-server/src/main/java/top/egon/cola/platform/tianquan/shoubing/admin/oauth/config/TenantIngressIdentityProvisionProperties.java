package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import jakarta.validation.Valid;
import java.net.URI;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityService.Caller;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;

/** Deployment-owned allowlist. An unconfigured process admits no provisioning workload. */
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressFormats;

@Validated
@ConfigurationProperties(prefix = "egon.tianquan-shoubing.tenant-ingress-identity", ignoreUnknownFields = false)
public record TenantIngressIdentityProvisionProperties(List<@Valid EnvironmentBO> environments) {
    public TenantIngressIdentityProvisionProperties {
        environments = environments == null ? List.of() : List.copyOf(environments);
        if (environments.size() > 16 || environments.stream().map(EnvironmentBO::environment).distinct().count() != environments.size()) {
            throw invalid();
        }
    }

    public EnvironmentBO environment(String code) {
        return environments.stream().filter(value -> value.environment().equals(code)).findFirst().orElse(null);
    }

    public record EnvironmentBO(
            String environment, String domainSuffix, Set<String> initialAdminSubjects,
            List<@Valid CallerBindingBO> provisioningCallers, List<@Valid CallerBindingBO> verificationCallers,
            List<@Valid ApplicationTemplateBO> applications) {
        public EnvironmentBO {
            if (!matches(environment, TenantIngressIdentityProvisionDTO.ENVIRONMENT)
                    || !TenantIngressFormats.appHost("fixture." + domainSuffix)) {
                throw invalid();
            }
            initialAdminSubjects = initialAdminSubjects == null ? Set.of() : Set.copyOf(initialAdminSubjects);
            provisioningCallers = callers(provisioningCallers);
            verificationCallers = callers(verificationCallers);
            applications = applications == null ? List.of() : List.copyOf(applications);
            if (initialAdminSubjects.size() > 100 || initialAdminSubjects.stream()
                    .anyMatch(subject -> !matches(subject, TenantIngressIdentityProvisionDTO.SUBJECT))
                    || applications.size() > 4
                    || applications.stream().map(ApplicationTemplateBO::app).distinct().count() != applications.size()) {
                throw invalid();
            }
        }

        public ApplicationTemplateBO template(String app) {
            return applications.stream().filter(value -> value.app().equals(app)).findFirst().orElse(null);
        }

        private static List<CallerBindingBO> callers(List<CallerBindingBO> values) {
            List<CallerBindingBO> copied = values == null ? List.of() : List.copyOf(values);
            if (copied.size() > 8 || copied.stream().distinct().count() != copied.size()) throw invalid();
            return copied;
        }
    }

    public record CallerBindingBO(URI issuer, String clientId, String appId, String sourceBusiness,
            String sourceApplication, URI sourceResource, ServiceTokenContext scopeContext) {
        public CallerBindingBO {
            if (!secure(issuer) || !secure(sourceResource) || !identifier(clientId) || !identifier(appId)
                    || !identifier(sourceBusiness) || !identifier(sourceApplication) || scopeContext == null
                    || (scopeContext == ServiceTokenContext.PLATFORM
                    ? !"/platform".equals(issuer.getRawPath())
                    : !issuer.getRawPath().matches("/tenants/" + TenantIngressIdentityProvisionDTO.POSITIVE_LONG))) {
                throw invalid();
            }
        }

        public boolean matchesCaller(Caller caller, String environment) {
            var principal = caller.principal();
            return issuer.toASCIIString().equals(caller.realm().getIssuer().toASCIIString())
                    && clientId.equals(principal.clientId()) && appId.equals(principal.appId())
                    && sourceBusiness.equals(principal.sourceBizCode()) && sourceApplication.equals(principal.sourceAppCode())
                    && environment.equals(principal.sourceEnvironment()) && scopeContext == principal.scopeContext()
                    && sourceResource.toASCIIString().equals(caller.sourceResource().toASCIIString());
        }
    }

    public record ApplicationTemplateBO(String app, String resourceServerId, URI resourceUri,
            String businessCode, String applicationCode, String rbacApplicationCode, String entryPermissionCode,
            String managementClientId, List<String> scopes) {
        public ApplicationTemplateBO {
            scopes = List.copyOf(Objects.requireNonNull(scopes, "OAuth scopes"));
            if (!TenantIngressIdentityProvisionDTO.APPS.contains(app) || !identifier(resourceServerId)
                    || !secure(resourceUri) || !identifier(businessCode) || !app.equals(applicationCode)
                    || !identifier(rbacApplicationCode) || !matches(entryPermissionCode, "[A-Za-z0-9._:-]{1,256}")
                    || !identifier(managementClientId) || scopes.size() > 64
                    || scopes.stream().anyMatch(scope -> !matches(scope, "[A-Za-z0-9._:-]{1,128}"))
                    || scopes.stream().distinct().count() != scopes.size()
                    || !scopes.containsAll(Set.of("openid", "profile", app + ":entry"))) {
                throw invalid();
            }
            scopes = scopes.stream().sorted().toList();
        }
    }

    private static boolean identifier(String value) { return matches(value, "[A-Za-z0-9][A-Za-z0-9._~-]{0,127}"); }

    private static boolean matches(String value, String expression) { return value != null && value.matches(expression); }

    private static boolean secure(URI uri) {
        return uri != null && "https".equals(uri.getScheme()) && uri.getHost() != null
                && uri.getUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null
                && uri.normalize().equals(uri) && uri.toASCIIString().length() <= 2048;
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("TENANT_INGRESS_IDENTITY_POLICY_INVALID");
    }
}

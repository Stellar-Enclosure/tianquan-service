package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CanonicalJson;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;

import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

@ConfigurationProperties("egon.tianquan-jianshen.tenant-ingress-provisioning")
public record AuthorizationProvisionProperties(Map<String, EnvironmentBindingVO> environments) {

    public static final String EXECUTE_SCOPE = "service:tenant-ingress:authorization-execute";
    private static final Set<String> SKIP_ALLOWED = Set.of("portal", "tianquan-jianshen");

    public AuthorizationProvisionProperties {
        environments = environments == null ? Map.of() : Map.copyOf(environments);
        environments.keySet().forEach(environment -> {
            if (!environment.matches("[a-z][a-z0-9-]{0,31}")) {
                throw new IllegalArgumentException("Invalid tenant ingress environment");
            }
        });
    }

    public record EnvironmentBindingVO(CallerBindingVO caller, AuthorityBindingVO authority,
                                       Map<String, ApplicationTemplateVO> templates, Set<String> skipDefaultRole) {

        @ConstructorBinding
        public EnvironmentBindingVO {
            Objects.requireNonNull(caller, "Tenant ingress caller is required");
            Objects.requireNonNull(authority, "Tenant ingress authority is required");
            templates = templates == null ? Map.of() : Map.copyOf(templates);
            skipDefaultRole = skipDefaultRole == null ? Set.of() : Set.copyOf(skipDefaultRole);
            if (templates.keySet().stream().anyMatch(app -> !AuthorizationProvisionCommandDTO.supportedApplication(app))) {
                throw new IllegalArgumentException("Invalid tenant ingress application template key");
            }
            if (!SKIP_ALLOWED.containsAll(skipDefaultRole) || skipDefaultRole.stream().anyMatch(templates::containsKey)) {
                throw new IllegalArgumentException("Invalid explicit tenant ingress default-role policy");
            }
        }

        public EnvironmentBindingVO(CallerBindingVO caller, AuthorityBindingVO authority,
                Map<String, ApplicationTemplateVO> templates) {
            this(caller, authority, templates, Set.of());
        }

        public String policyProfileDigest(AuthorizationProvisionCommandDTO command) {
            return CanonicalJson.digest(Map.of("schemaVersion", AuthorizationProvisionCommandDTO.POLICY_PROFILE_VERSION,
                    "environment", command.environment(),
                    "applications", command.sortedApplications().stream().map(this::applicationPolicy).toList()));
        }

        private Map<String, Object> applicationPolicy(String application) {
            if (skipDefaultRole.contains(application)) {
                return Map.of("application", application, "policy", "SKIP_DEFAULT_ROLE", "policyVersion", "1");
            }
            var template = templates.get(application);
            if (template == null) {
                throw new IllegalArgumentException("Missing tenant ingress default-role template");
            }
            return Map.of("application", application, "policy", "DEFAULT_ROLE",
                    "templateVersion", Long.toString(template.version()), "businessCode", template.businessCode(),
                    "namespaceCode", template.namespaceCode(), "expectedActiveRevision", Long.toString(template.expectedActiveRevision()),
                    "roleName", template.roleName(), "permissionCodes", template.permissionCodes().stream().sorted().toList());
        }
    }

    static boolean supportsSkipDefaultRole(String application) {
        return SKIP_ALLOWED.contains(application);
    }

    public record CallerBindingVO(URI issuer, String clientId, String appId, URI resourceUri,
                                  ServiceTokenContext context, String tenantId) {

        public CallerBindingVO {
            requireHttps(issuer, false);
            requireIdentifier(clientId);
            requireIdentifier(appId);
            requireHttps(resourceUri, false);
            requireServiceContext(context, tenantId);
        }

        public boolean allows(URI verifiedIssuer, ServiceIdentityPrincipal principal) {
            return verifiedIssuer != null && issuer.toString().equals(verifiedIssuer.toString())
                    && clientId.equals(principal.clientId()) && appId.equals(principal.appId())
                    && resourceUri.toString().equals(principal.resourceUri().toString())
                    && "xingyuan".equals(principal.sourceBizCode()) && "tianshu".equals(principal.sourceAppCode())
                    && principal.scopeContext() == context && Objects.equals(tenantId, principal.tenantId())
                    && principal.scopes().contains(EXECUTE_SCOPE);
        }
    }

    public record AuthorityBindingVO(URI origin, URI tokenIssuer, String registrationId, String appId, URI resourceUri,
                                     ServiceTokenContext context, String tenantId) {

        public AuthorityBindingVO {
            requireHttps(origin, true);
            requireHttps(tokenIssuer, false);
            requireIdentifier(registrationId);
            requireIdentifier(appId);
            requireHttps(resourceUri, false);
            requireServiceContext(context, tenantId);
        }
    }

    /** Exact per-application template in the target tenant's catalog. */
    public record ApplicationTemplateVO(long version, String businessCode, String namespaceCode,
                                        long expectedActiveRevision, String roleName, List<String> permissionCodes) {

        public ApplicationTemplateVO {
            requireIdentifier(businessCode);
            requireIdentifier(namespaceCode);
            if (version < 1 || expectedActiveRevision < 1 || roleName == null || roleName.isBlank()
                    || !roleName.equals(roleName.strip()) || roleName.length() > 128) {
                throw new IllegalArgumentException("Invalid tenant ingress role template");
            }
            permissionCodes = List.copyOf(permissionCodes);
            if (permissionCodes.isEmpty() || permissionCodes.size() > 128
                    || new HashSet<>(permissionCodes).size() != permissionCodes.size()
                    || permissionCodes.stream().anyMatch(ApplicationTemplateVO::forbiddenPermission)) {
                throw new IllegalArgumentException("Forbidden invalid or platform permission in tenant ingress template");
            }
        }

        private static boolean forbiddenPermission(String permission) {
            if (!permission.matches("[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")) return true;
            String code = permission.toUpperCase(Locale.ROOT).replaceAll("[.:/-]", "_");
            return code.startsWith("SYSTEM_") || code.startsWith("SERVICE_") || code.startsWith("RBAC3_")
                    || code.startsWith("TIANSHU_TENANT_INGRESS_") || code.startsWith("TIANSHU_ADMIN")
                    || code.startsWith("YUHENG_ADMIN") || code.contains("PLATFORM_ADMIN")
                    || code.startsWith("PLATFORM_") || code.startsWith("TIANQUAN_SHOUBING_");
        }
    }

    private static void requireServiceContext(ServiceTokenContext context, String tenantId) {
        if (context == null || context == ServiceTokenContext.PLATFORM && tenantId != null
                || context == ServiceTokenContext.TENANT && !AuthorizationProvisionCommandDTO.isCanonicalPositiveLong(tenantId)) {
            throw new IllegalArgumentException("Invalid tenant ingress SERVICE context");
        }
    }

    private static void requireHttps(URI uri, boolean originOnly) {
        if (uri == null || !"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getRawQuery() != null || uri.getRawFragment() != null || !uri.equals(uri.normalize())
                || originOnly && !uri.getRawPath().isEmpty() && !"/".equals(uri.getRawPath())) {
            throw new IllegalArgumentException("Invalid tenant ingress authority URI");
        }
    }

    private static void requireIdentifier(String value) {
        if (value == null || !value.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,127}")) {
            throw new IllegalArgumentException("Invalid tenant ingress binding identifier");
        }
    }
}

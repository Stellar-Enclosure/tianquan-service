package top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.OAuthClientPurposeEnum;
import top.egon.cola.platform.tianquan.shoubing.core.oauth.OAuthClient;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ResourceServer;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ResourceServerStatus;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.domain.bo.OAuthResourceBO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressFormats;

/** Long-lived identity registration, independent of an ingress snapshot's serving lease. */
public record OAuthHumanIssuerBindingBO(long tenantId, URI issuer, List<ClientBindingBO> clients) {
    private static final Map<String, Set<String>> REDIRECTS = Map.of(
            "portal", Set.of("/portal/auth/oidc/callback/portal-path-v1"),
            "tianquan-jianshen", Set.of("/jianshen/auth/oidc/callback/jianshen-path-v1",
                    "/jianshen/auth/oidc/popup/jianshen-path-v1",
                    "/auth/oidc/child-popup/tianquan-jianshen/jianshen-path-v1"),
            "yuheng", Set.of("/yuheng/auth/oidc/callback/yuheng-path-v1", "/yuheng/auth/oidc/popup/yuheng-path-v1",
                    "/auth/oidc/child-popup/yuheng/yuheng-path-v1"),
            "tianshu", Set.of("/tianshu/auth/oidc/callback/tianshu-path-v1", "/tianshu/auth/oidc/popup/tianshu-path-v1",
                    "/auth/oidc/child-popup/tianshu/tianshu-path-v1"),
            "yaoguang", Set.of("/yaoguang/auth/oidc/callback/yaoguang-path-v1", "/yaoguang/auth/oidc/popup/yaoguang-path-v1",
                    "/auth/oidc/child-popup/yaoguang/yaoguang-path-v1"),
            "tianji", Set.of("/tianji/auth/oidc/callback/tianji-path-v1", "/tianji/auth/oidc/popup/tianji-path-v1",
                    "/auth/oidc/child-popup/tianji/tianji-path-v1"),
            "tianxuan", Set.of("/tianxuan/auth/oidc/callback/tianxuan-path-v1", "/tianxuan/auth/oidc/popup/tianxuan-path-v1",
                    "/auth/oidc/child-popup/tianxuan/tianxuan-path-v1"));

    public OAuthHumanIssuerBindingBO {
        if (tenantId <= 0 || !isHumanOrigin(issuer) || clients == null || clients.isEmpty() || clients.size() > REDIRECTS.size()) {
            throw invalid();
        }
        clients = List.copyOf(clients);
        if (clients.stream().map(ClientBindingBO::clientId).distinct().count() != clients.size()
                || clients.stream().map(ClientBindingBO::appCode).distinct().count() != clients.size()
                || clients.stream().map(binding -> binding.resource().toASCIIString()).distinct().count() != clients.size()) {
            throw invalid();
        }
        String appHost = issuer.getHost().substring("auth-".length());
        for (ClientBindingBO client : clients) {
            Set<String> paths = REDIRECTS.get(client.appCode());
            if (paths == null || client.redirectUris().stream().anyMatch(uri -> !appHost.equals(uri.getRawAuthority())
                    || !paths.contains(uri.getRawPath()))
                    || client.redirectUris().stream().noneMatch(uri -> uri.getRawPath().contains("/auth/oidc/callback/"))) {
                throw invalid();
            }
        }
    }

    public static boolean isHumanOrigin(URI issuer) {
        return TenantIngressFormats.humanIssuer(issuer);
    }

    public boolean matchesClient(OAuthClientBO client) {
        return clients.stream().anyMatch(binding -> binding.matches(client));
    }

    public boolean matchesClient(String clientId, URI resource) {
        return clients.stream().anyMatch(binding -> binding.clientId().equals(clientId)
                && binding.resource().toASCIIString().equals(resource.toASCIIString()));
    }

    public boolean managed() {
        return clients.stream().allMatch(client -> client.resourceOwner() != null);
    }

    public ResourceOwnerBO resourceOwner(String clientId, URI audience) {
        return clients.stream().filter(value -> value.clientId().equals(clientId)
                && value.resource().toASCIIString().equals(audience.toASCIIString()))
                .findFirst().map(ClientBindingBO::resourceOwner).orElse(null);
    }

    public boolean containsProtocolBinding(ClientBindingBO expected) {
        return clients.stream().anyMatch(actual -> actual.appCode().equals(expected.appCode())
                && actual.clientId().equals(expected.clientId()) && actual.resource().equals(expected.resource())
                && Set.copyOf(actual.redirectUris()).equals(Set.copyOf(expected.redirectUris())));
    }

    public record ClientBindingBO(String appCode, String clientId, URI resource, List<URI> redirectUris,
            ResourceOwnerBO resourceOwner, List<String> approvedScopes) {
        public ClientBindingBO(String appCode, String clientId, URI resource, List<URI> redirectUris) {
            this(appCode, clientId, resource, redirectUris, null, List.of());
        }

        public ClientBindingBO {
            if (appCode == null || clientId == null || !clientId.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
                    || !validUri(resource) || redirectUris == null || redirectUris.isEmpty()
                    || redirectUris.size() > 3 || redirectUris.stream().anyMatch(uri -> !validUri(uri))
                    || redirectUris.stream().map(URI::toASCIIString).distinct().count() != redirectUris.size()) {
                throw invalid();
            }
            redirectUris = List.copyOf(redirectUris);
            approvedScopes = approvedScopes == null ? List.of() : List.copyOf(approvedScopes);
            if (resourceOwner != null && (approvedScopes.isEmpty() || !appCode.equals(resourceOwner.appCode()))) {
                throw invalid();
            }
        }

        private boolean matches(OAuthClientBO client) {
            return client.getClientType() == OAuthClient.ClientType.PUBLIC && client.getPurpose() == OAuthClientPurposeEnum.USER
                    && !client.isBrowserBound() && clientId.equals(client.getClientId())
                    && Objects.equals(client.getResourceUris(), List.of(resource.toASCIIString()))
                    && (resourceOwner == null || client.getAllowedScopes() != null
                    && Set.copyOf(client.getAllowedScopes()).equals(Set.copyOf(approvedScopes)))
                    && client.getRedirectUris() != null && client.getRedirectUris().size() == redirectUris.size()
                    && Set.copyOf(client.getRedirectUris()).equals(Set.copyOf(redirectUris.stream().map(URI::toASCIIString).toList()));
        }

        private static boolean validUri(URI uri) {
            return uri != null && "https".equals(uri.getScheme()) && uri.getHost() != null
                    && uri.getUserInfo() == null && uri.getRawQuery() == null && uri.getRawFragment() == null
                    && uri.toASCIIString().length() <= 2048 && uri.normalize().equals(uri);
        }
    }

    /** Exact platform resource identity behind one tenant-specific USER audience. */
    public record ResourceOwnerBO(String resourceServerId, URI uri, String bizCode, String appCode, String environment,
            String managementClientId, String rbacApplicationCode, String entryPermissionCode) {
        public ResourceOwnerBO {
            Objects.requireNonNull(resourceServerId);
            Objects.requireNonNull(uri);
            Objects.requireNonNull(bizCode);
            Objects.requireNonNull(appCode);
            Objects.requireNonNull(environment);
            Objects.requireNonNull(managementClientId);
            Objects.requireNonNull(rbacApplicationCode);
            Objects.requireNonNull(entryPermissionCode);
        }

        public boolean matches(ResourceServer value) {
            return value.active() && matches(value.resourceServerId(), value.resourceUri(), value.bizCode(),
                    value.appCode(), value.environment(), value.managementClientId(), value.rbacApplicationCode(),
                    value.entryPermissionCode());
        }

        public boolean matches(OAuthResourceBO value) {
            return value.getStatus() == ResourceServerStatus.ACTIVE && matches(value.getResourceServerId(),
                    value.getResourceUri(), value.getBizCode(), value.getAppCode(), value.getEnvironment(),
                    value.getManagementClientId(), value.getRbacApplicationCode(), value.getEntryPermissionCode());
        }

        private boolean matches(String id, URI resource, String business, String application, String env,
                String manager, String permissionApp, String permission) {
            return resourceServerId.equals(id) && resource != null && uri.toASCIIString().equals(resource.toASCIIString())
                    && bizCode.equals(business) && appCode.equals(application) && environment.equals(env)
                    && managementClientId.equals(manager) && rbacApplicationCode.equals(permissionApp)
                    && entryPermissionCode.equals(permission);
        }
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("OAUTH_HUMAN_ISSUER_BINDING_INVALID");
    }
}

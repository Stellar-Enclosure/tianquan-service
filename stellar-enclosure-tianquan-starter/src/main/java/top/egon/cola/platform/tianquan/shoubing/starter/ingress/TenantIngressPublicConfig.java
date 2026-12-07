package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressMaterialCodec.fields;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressMaterialCodec.invalid;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressMaterialCodec.string;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressMaterialCodec.text;

final class TenantIngressPublicConfig {
    private static final Set<String> PORTAL = Set.of("oauthConfig", "childBindings", "portalManifest", "portalEnvironment");
    private static final Set<String> APPLICATION = Set.of("oauthConfig", "permissionNamespace", "permissionEnvironment");
    private static final Set<String> APP_OAUTH = Set.of("webOrigin", "embeddedOrigin", "activeResource", "resource",
            "apiBaseUrl", "registrations");
    private static final Set<String> YUHENG_OAUTH = Set.of("webOrigin", "embeddedOrigin", "activeResource",
            "tianshuConsoleUrl", "workspaces");
    private static final Set<String> REGISTRATION = Set.of("id", "tenantId", "issuer", "clientId", "resource",
            "apiBaseUrl", "scopes", "authorizationEndpoint", "tokenEndpoint", "jwksUri", "redirectUri", "browserBound");
    private static final Set<String> CHILD_BINDING = Set.of("resource", "url", "standaloneUrl");
    private static final Set<String> CHILD_MANIFEST = Set.of("key", "displayName", "resource", "url", "standaloneUrl",
            "version", "contractVersion", "compatibleHostRange", "requiredCapabilities");

    private TenantIngressPublicConfig() { }

    static void validate(JsonNode config, String app, String host, String tenantId,
            Map<String, TenantIngressIssuerBindingVO> appBindings) {
        TenantIngressIssuerBindingVO binding = appBindings.get(app);
        String origin = "https://" + host;
        String appPath = "/" + TenantIngressRoutePolicy.shortCode(app);
        String id = appPath.substring(1) + "-path-v1";
        JsonNode oauth = config.get("oauthConfig");
        JsonNode registrations;
        if ("portal".equals(app)) {
            fields(config, PORTAL, PORTAL);
            Set<String> oauthFields = Set.of("activeResource", "registrations");
            fields(oauth, oauthFields, oauthFields);
            string(config, "portalEnvironment");
            var children = new HashSet<>(appBindings.keySet());
            children.remove("portal");
            children(config.get("childBindings"), children, origin, appBindings, false);
            children(config.get("portalManifest"), children, origin, appBindings, true);
            if (!config.get("childBindings").properties().stream().map(java.util.Map.Entry::getKey).collect(java.util.stream.Collectors.toSet())
                    .equals(config.get("portalManifest").properties().stream().map(java.util.Map.Entry::getKey)
                            .collect(java.util.stream.Collectors.toSet()))) {
                throw invalid();
            }
            registrations = oauth.get("registrations");
        } else {
            fields(config, APPLICATION, APPLICATION);
            string(config, "permissionNamespace");
            string(config, "permissionEnvironment");
            if ("yuheng".equals(app)) {
                fields(oauth, YUHENG_OAUTH, YUHENG_OAUTH);
                require(oauth, "tianshuConsoleUrl", origin + "/tianshu/");
                fields(oauth.get("workspaces"), Set.of("yuheng"), Set.of("yuheng"));
                registrations = oauth.get("workspaces").get("yuheng");
            } else {
                fields(oauth, APP_OAUTH, APP_OAUTH);
                require(oauth, "resource", binding.audience().toASCIIString());
                require(oauth, "apiBaseUrl", origin + appPath);
                registrations = oauth.get("registrations");
            }
            require(oauth, "webOrigin", origin);
            require(oauth, "embeddedOrigin", origin);
        }
        require(oauth, "activeResource", id);
        if (!registrations.isArray() || registrations.size() != 1) {
            throw invalid();
        }
        registration(registrations.get(0), app, origin, appPath, tenantId, id, binding);
    }

    private static void registration(JsonNode node, String app, String origin, String appPath, String tenantId, String id,
            TenantIngressIssuerBindingVO binding) {
        var allowed = new HashSet<>(REGISTRATION);
        if (!"portal".equals(app)) {
            allowed.add("popupRedirectUri");
            allowed.add("embeddedPopupRedirectUri");
        }
        fields(node, allowed, REGISTRATION);
        String issuer = binding.issuer().toASCIIString();
        require(node, "issuer", issuer);
        require(node, "id", id);
        require(node, "tenantId", tenantId);
        require(node, "clientId", binding.clientId());
        require(node, "resource", binding.audience().toASCIIString());
        require(node, "apiBaseUrl", origin + appPath);
        require(node, "authorizationEndpoint", issuer + "/oauth2/authorize");
        require(node, "tokenEndpoint", issuer + "/oauth2/token");
        require(node, "jwksUri", issuer + "/.well-known/jwks.json");
        require(node, "redirectUri", origin + appPath + "/auth/oidc/callback/" + id);
        if (node.has("popupRedirectUri")) {
            require(node, "popupRedirectUri", origin + appPath + "/auth/oidc/popup/" + id);
        }
        if (node.has("embeddedPopupRedirectUri")) {
            require(node, "embeddedPopupRedirectUri", origin + "/auth/oidc/child-popup/" + app + "/" + id);
        }
        var scopes = node.get("scopes");
        if (!node.get("browserBound").isBoolean() || scopes.isEmpty()) {
            throw invalid();
        }
        identifiers(scopes);
    }

    private static void children(JsonNode children, Set<String> apps, String origin,
            Map<String, TenantIngressIssuerBindingVO> bindings, boolean manifest) {
        fields(children, apps, Set.of());
        children.fields().forEachRemaining(entry -> {
            String app = entry.getKey();
            JsonNode child = entry.getValue();
            String shortCode = TenantIngressRoutePolicy.shortCode(app);
            Set<String> childFields = manifest ? CHILD_MANIFEST : CHILD_BINDING;
            fields(child, childFields, childFields);
            require(child, "resource", bindings.get(app).audience().toASCIIString());
            require(child, "url", origin + "/" + shortCode + "/");
            String standalone = string(child, "standaloneUrl");
            boolean supportedStandalone = ("jianshen".equals(shortCode) || "yuheng".equals(shortCode))
                    && standalone.equals(origin + "/" + shortCode + "/auth/standalone/" + shortCode + "-path-v1");
            if (!standalone.equals(origin + "/" + shortCode + "/") && !supportedStandalone) {
                throw invalid();
            }
            if (manifest) {
                require(child, "key", app);
                child.fields().forEachRemaining(field -> {
                    if ("requiredCapabilities".equals(field.getKey())) {
                        identifiers(field.getValue());
                    } else {
                        text(field.getValue());
                    }
                });
            }
        });
    }

    private static void identifiers(JsonNode values) {
        if (!values.isArray() || values.size() > 64) {
            throw invalid();
        }
        values.forEach(value -> {
            if (!text(value).matches("[A-Za-z0-9:._-]{1,128}")) {
                throw invalid();
            }
        });
    }

    private static void require(JsonNode node, String key, String expected) {
        if (!expected.equals(string(node, key))) {
            throw invalid();
        }
    }
}

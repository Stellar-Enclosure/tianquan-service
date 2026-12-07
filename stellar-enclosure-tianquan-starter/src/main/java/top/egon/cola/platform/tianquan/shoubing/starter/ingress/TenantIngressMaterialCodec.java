package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectWriter;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** Defines the one canonical manifest byte format and verifies public config against its identity binding. */
public final class TenantIngressMaterialCodec {
    private static final Set<String> MATERIAL = Set.of("identityTenantId", "host", "authHost", "revision",
            "apps", "configs", "issuerBindings");
    private static final Set<String> APP = Set.of("appCode", "enabled", "routes");
    private static final Set<String> BINDING = Set.of("issuer", "audience", "clientId");
    private final ObjectWriter writer;

    public TenantIngressMaterialCodec(ObjectMapper mapper) {
        this.writer = mapper.writer().without(SerializationFeature.INDENT_OUTPUT)
                .without(JsonGenerator.Feature.ESCAPE_NON_ASCII);
    }

    public byte[] canonicalBytes(JsonNode material) {
        try {
            return writer.writeValueAsBytes(sorted(material, 0));
        } catch (JsonProcessingException invalid) {
            throw invalid();
        }
    }

    public String digest(JsonNode material) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonicalBytes(material)));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    public TenantIngressSnapshotVO decode(JsonNode material) {
        fields(material, MATERIAL, MATERIAL);
        String identityTenantId = string(material, "identityTenantId");
        String revision = string(material, "revision");
        TenantIngressFormats.positiveLong(identityTenantId);
        TenantIngressFormats.positiveLong(revision);
        String host = string(material, "host");
        String authHost = string(material, "authHost");
        if (!TenantIngressFormats.appHost(host) || !("auth-" + host).equals(authHost)) {
            throw invalid();
        }
        Map<String, TenantIngressAppVO> apps = readApps(material.get("apps"));
        var publicConfigs = new HashMap<String, String>();
        var bindings = new HashMap<String, TenantIngressIssuerBindingVO>();
        Set<String> activeWebApps = apps.values().stream()
                .filter(TenantIngressAppVO::enabled)
                .map(TenantIngressAppVO::appCode)
                .filter(TenantIngressFormats.WEB_APPS::contains)
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
        if (!activeWebApps.isEmpty() && (!apps.containsKey(TenantIngressFormats.AUTH_APP)
                || !apps.get(TenantIngressFormats.AUTH_APP).enabled())) {
            throw invalid();
        }
        fields(material.get("configs"), activeWebApps, activeWebApps);
        fields(material.get("issuerBindings"), activeWebApps, activeWebApps);
        for (String code : activeWebApps) {
            bindings.put(code, readBinding(material.get("issuerBindings").get(code), authHost));
        }
        for (String code : activeWebApps) {
            JsonNode config = material.get("configs").get(code);
            TenantIngressPublicConfig.validate(config, code, host, identityTenantId, bindings);
            publicConfigs.put(code, safeJson(canonicalBytes(config)));
        }
        return new TenantIngressSnapshotVO(identityTenantId, host, authHost, revision, apps, publicConfigs, bindings);
    }

    private static Map<String, TenantIngressAppVO> readApps(JsonNode array) {
        if (!array.isArray() || array.isEmpty() || array.size() > 5) {
            throw invalid();
        }
        var apps = new HashMap<String, TenantIngressAppVO>();
        String previousCode = "";
        for (JsonNode item : array) {
            fields(item, APP, APP);
            String code = string(item, "appCode");
            JsonNode enabled = item.get("enabled");
            JsonNode routes = item.get("routes");
            if (!TenantIngressFormats.app(code) || previousCode.compareTo(code) >= 0
                    || !enabled.isBoolean() || !routes.isArray()) {
                throw invalid();
            }
            Set<String> allowed = TenantIngressRoutePolicy.permittedManifestPaths(code);
            var paths = new LinkedHashSet<String>();
            String previousPath = "";
            for (JsonNode route : routes) {
                String path = text(route);
                if (!allowed.contains(path) || previousPath.compareTo(path) >= 0) {
                    throw invalid();
                }
                paths.add(path);
                previousPath = path;
            }
            apps.put(code, new TenantIngressAppVO(code, enabled.booleanValue(), paths));
            previousCode = code;
        }
        return apps;
    }

    private static TenantIngressIssuerBindingVO readBinding(JsonNode node, String authHost) {
        fields(node, BINDING, BINDING);
        URI issuer = https(string(node, "issuer"));
        URI audience = https(string(node, "audience"));
        String clientId = string(node, "clientId");
        if (!issuer.toASCIIString().equals("https://" + authHost) || !clientId.matches("[A-Za-z0-9._:@-]{1,128}")) {
            throw invalid();
        }
        return new TenantIngressIssuerBindingVO(issuer, audience, clientId);
    }

    static URI https(String raw) {
        URI uri = URI.create(raw);
        if (!"https".equals(uri.getScheme()) || uri.getHost() == null || uri.isOpaque()
                || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !uri.normalize().equals(uri) || !uri.toASCIIString().equals(raw)
                || uri.getPort() == 0 || uri.getPort() > 65535) {
            throw invalid();
        }
        return uri;
    }

    static void fields(JsonNode node, Set<String> allowed, Set<String> required) {
        if (node == null || !node.isObject() || !required.stream().allMatch(node::has)) {
            throw invalid();
        }
        node.fieldNames().forEachRemaining(key -> {
            if (!allowed.contains(key)) {
                throw invalid();
            }
        });
    }

    static String string(JsonNode node, String name) {
        return text(node.get(name));
    }

    static String text(JsonNode node) {
        if (node == null || !node.isTextual() || node.textValue().isBlank() || node.textValue().length() > 4096) {
            throw invalid();
        }
        return node.textValue();
    }

    private static JsonNode sorted(JsonNode value, int depth) {
        if (value == null || depth > 24) {
            throw invalid();
        }
        if (value.isObject()) {
            Map<String, JsonNode> children = new TreeMap<>();
            value.fields().forEachRemaining(field -> children.put(field.getKey(), sorted(field.getValue(), depth + 1)));
            var result = JsonNodeFactory.instance.objectNode();
            children.forEach(result::set);
            return result;
        }
        if (value.isArray()) {
            var result = JsonNodeFactory.instance.arrayNode();
            value.forEach(item -> result.add(sorted(item, depth + 1)));
            return result;
        }
        if (value.isNull() || value.isBoolean() || value.isIntegralNumber() || value.isTextual()) {
            return value;
        }
        throw invalid();
    }

    private static String safeJson(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8).replace("<", "\\u003c").replace(">", "\\u003e")
                .replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029");
    }

    static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid tenant ingress material");
    }
}

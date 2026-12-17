package top.egon.cola.platform.tianquan.infrastructure.gateway;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.domain.gateway.TenantGatewayRouteGateway;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Publishes per-tenant subdomain HTTPRoutes to Cilium Gateway API (gateway.networking.k8s.io/v1)
 * directly through the in-cluster Kubernetes API using least-privilege ServiceAccount RBAC.
 */
@Component
public class CiliumGatewayRouteGateway implements TenantGatewayRouteGateway {

    private static final Logger log = LoggerFactory.getLogger(CiliumGatewayRouteGateway.class);

    private static final String SA_TOKEN_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/token";
    private static final String SA_CA_PATH = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
    private static final List<String> OPTIONAL_APPS = List.of(
            "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan", "chuanshe", "zongren", "bodu", "liesi");
    private static final List<String> ALL_ROUTE_SUFFIXES = List.of(
            "entry", "portal", "tianquan", "tianshu", "yuheng", "yaoguang", "tianji", "tianxuan", "chuanshe", "zongren", "bodu", "liesi");

    private final boolean enabled;
    private final String namespace;
    private final String gatewayName;
    private final String sectionName;
    private final String baseDomain;
    private final String tianshuUpstreamHost;
    private final String yaoguangUpstreamHost;
    private final String yuhengUpstreamHost;
    private final String tianjiUpstreamHost;
    private final ObjectMapper objectMapper;
    private volatile HttpClient k8sClient;

    public CiliumGatewayRouteGateway(
            @Value("${tianquan.gateway.enabled:false}") boolean enabled,
            @Value("${tianquan.gateway.namespace:ziwei-test}") String namespace,
            @Value("${tianquan.gateway.name:stellar-test-gw}") String gatewayName,
            @Value("${tianquan.gateway.section-name:tenant-entry-https}") String sectionName,
            @Value("${tianquan.gateway.base-domain:stellar.k8s.internal.egon.top}") String baseDomain,
            @Value("${tianquan.gateway.tianshu-upstream-host:tianshu.test.stellar.k8s.internal.egon.top}") String tianshuUpstreamHost,
            @Value("${tianquan.gateway.yaoguang-upstream-host:yaoguang.test.stellar.k8s.internal.egon.top}") String yaoguangUpstreamHost,
            @Value("${tianquan.gateway.yuheng-upstream-host:yuheng.test.stellar.k8s.internal.egon.top}") String yuhengUpstreamHost,
            @Value("${tianquan.gateway.tianji-upstream-host:tianji.test.stellar.k8s.internal.egon.top}") String tianjiUpstreamHost,
            ObjectMapper objectMapper) {
        this.enabled = enabled;
        this.namespace = namespace == null || namespace.isBlank() ? "ziwei-test" : namespace.trim();
        this.gatewayName = gatewayName == null || gatewayName.isBlank() ? "stellar-test-gw" : gatewayName.trim();
        this.sectionName = sectionName == null || sectionName.isBlank() ? "tenant-entry-https" : sectionName.trim();
        this.baseDomain = baseDomain == null || baseDomain.isBlank() ? "stellar.k8s.internal.egon.top" : baseDomain.trim().toLowerCase(Locale.ROOT);
        this.tianshuUpstreamHost = tianshuUpstreamHost == null || tianshuUpstreamHost.isBlank()
                ? "tianshu.test." + this.baseDomain
                : tianshuUpstreamHost.trim().toLowerCase(Locale.ROOT);
        this.yaoguangUpstreamHost = yaoguangUpstreamHost == null || yaoguangUpstreamHost.isBlank()
                ? "yaoguang.test." + this.baseDomain
                : yaoguangUpstreamHost.trim().toLowerCase(Locale.ROOT);
        this.yuhengUpstreamHost = yuhengUpstreamHost == null || yuhengUpstreamHost.isBlank()
                ? "yuheng.test." + this.baseDomain
                : yuhengUpstreamHost.trim().toLowerCase(Locale.ROOT);
        this.tianjiUpstreamHost = tianjiUpstreamHost == null || tianjiUpstreamHost.isBlank()
                ? "tianji.test." + this.baseDomain
                : tianjiUpstreamHost.trim().toLowerCase(Locale.ROOT);
        this.objectMapper = objectMapper;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public String namespace() {
        return namespace;
    }

    @Override
    public String gatewayName() {
        return gatewayName;
    }

    @Override
    public String baseDomain() {
        return baseDomain;
    }

    @Override
    public String buildDomain(String subdomain) {
        if (subdomain == null || subdomain.isBlank()) {
            return "";
        }
        String clean = subdomain.trim().toLowerCase(Locale.ROOT);
        if (clean.endsWith("." + baseDomain)) {
            return clean;
        }
        return clean + "." + baseDomain;
    }

    @Override
    public RouteSyncResult syncTenantRoutes(String tenantCode, String subdomain, String status, List<String> subscribedApps) {
        String safeCode = sanitizeName(tenantCode);
        String domain = buildDomain(subdomain);
        if (!"ACTIVE".equalsIgnoreCase(status) || domain.isBlank()) {
            return deleteTenantRoutes(safeCode);
        }

        Set<String> appSet = new LinkedHashSet<>();
        if (subscribedApps != null) {
            for (String app : subscribedApps) {
                if (app != null && !app.isBlank()) {
                    appSet.add(app.trim().toLowerCase(Locale.ROOT));
                }
            }
        }
        appSet.add("tianquan");

        List<String> expectedRoutes = new ArrayList<>();
        expectedRoutes.add(safeCode + "-entry");
        expectedRoutes.add(safeCode + "-portal");
        expectedRoutes.add(safeCode + "-tianquan");
        for (String app : OPTIONAL_APPS) {
            if (appSet.contains(app)) {
                expectedRoutes.add(safeCode + "-" + app);
            }
        }

        if (!enabled) {
            return new RouteSyncResult("SKIPPED", "Cilium Gateway 自动下发未开启（本地/测试模式）", expectedRoutes, domain);
        }

        try {
            String apiBase = resolveK8sApiBase();
            String token = Files.readString(Path.of(SA_TOKEN_PATH), StandardCharsets.UTF_8).trim();
            HttpClient client = getOrCreateClient();

            List<String> synced = new ArrayList<>();
            upsertRoute(client, apiBase, token, buildEntryRoute(safeCode, domain));
            synced.add(safeCode + "-entry");

            upsertRoute(client, apiBase, token, buildPortalRoute(safeCode, domain));
            synced.add(safeCode + "-portal");

            upsertRoute(client, apiBase, token, buildTianquanRoute(safeCode, domain));
            synced.add(safeCode + "-tianquan");

            for (String app : OPTIONAL_APPS) {
                String routeName = safeCode + "-" + app;
                if (appSet.contains(app)) {
                    upsertRoute(client, apiBase, token, buildAppRoute(safeCode, app, domain));
                    synced.add(routeName);
                } else {
                    deleteRouteIfExists(client, apiBase, token, routeName);
                }
            }
            return new RouteSyncResult(
                    "SYNCED",
                    "已下发 " + synced.size() + " 条 Cilium HTTPRoute 至网关 " + gatewayName + " (" + String.join(", ", synced) + ")",
                    synced,
                    domain
            );
        } catch (Exception ex) {
            log.warn("Failed to sync Cilium HTTPRoutes for tenant={} domain={}: {}", safeCode, domain, ex.getMessage());
            return new RouteSyncResult("FAILED", "Cilium 路由下发失败: " + ex.getMessage(), List.of(), domain);
        }
    }

    @Override
    public RouteSyncResult deleteTenantRoutes(String tenantCode) {
        String safeCode = sanitizeName(tenantCode);
        if (!enabled) {
            return new RouteSyncResult("DISABLED", "租户已停用或未配置子域名（本地模式跳过 Cilium 清理）", List.of(), "");
        }
        try {
            String apiBase = resolveK8sApiBase();
            String token = Files.readString(Path.of(SA_TOKEN_PATH), StandardCharsets.UTF_8).trim();
            HttpClient client = getOrCreateClient();
            int removed = 0;
            for (String suffix : ALL_ROUTE_SUFFIXES) {
                if (deleteRouteIfExists(client, apiBase, token, safeCode + "-" + suffix)) {
                    removed++;
                }
            }
            return new RouteSyncResult(
                    "DISABLED",
                    "租户已停用或未绑定子域名，已清理 " + removed + " 条 Cilium HTTPRoute",
                    List.of(),
                    ""
            );
        } catch (Exception ex) {
            log.warn("Failed to cleanup Cilium HTTPRoutes for tenant={}: {}", safeCode, ex.getMessage());
            return new RouteSyncResult("FAILED", "Cilium 路由清理失败: " + ex.getMessage(), List.of(), "");
        }
    }

    private void upsertRoute(HttpClient client, String apiBase, String token, Map<String, Object> routeSpec) throws Exception {
        @SuppressWarnings("unchecked")
        Map<String, Object> metadata = (Map<String, Object>) routeSpec.get("metadata");
        String name = String.valueOf(metadata.get("name"));
        String collectionUrl = apiBase + "/apis/gateway.networking.k8s.io/v1/namespaces/" + namespace + "/httproutes";
        String itemUrl = collectionUrl + "/" + name;

        HttpRequest getReq = HttpRequest.newBuilder(URI.create(itemUrl))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .GET()
                .build();
        HttpResponse<String> getResp = client.send(getReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));

        if (getResp.statusCode() == 200) {
            JsonNode existing = objectMapper.readTree(getResp.body());
            String rv = existing.path("metadata").path("resourceVersion").asText("");
            if (!rv.isBlank()) {
                metadata.put("resourceVersion", rv);
            }
            String payload = objectMapper.writeValueAsString(routeSpec);
            HttpRequest putReq = HttpRequest.newBuilder(URI.create(itemUrl))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(10))
                    .PUT(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> putResp = client.send(putReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (putResp.statusCode() < 200 || putResp.statusCode() >= 300) {
                throw new IllegalStateException("PUT HTTPRoute " + name + " -> HTTP " + putResp.statusCode() + ": " + truncate(putResp.body()));
            }
        } else if (getResp.statusCode() == 404) {
            String payload = objectMapper.writeValueAsString(routeSpec);
            HttpRequest postReq = HttpRequest.newBuilder(URI.create(collectionUrl))
                    .header("Authorization", "Bearer " + token)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(10))
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> postResp = client.send(postReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (postResp.statusCode() < 200 || postResp.statusCode() >= 300) {
                throw new IllegalStateException("POST HTTPRoute " + name + " -> HTTP " + postResp.statusCode() + ": " + truncate(postResp.body()));
            }
        } else {
            throw new IllegalStateException("GET HTTPRoute " + name + " -> HTTP " + getResp.statusCode() + ": " + truncate(getResp.body()));
        }
    }

    private boolean deleteRouteIfExists(HttpClient client, String apiBase, String token, String name) throws Exception {
        String itemUrl = apiBase + "/apis/gateway.networking.k8s.io/v1/namespaces/" + namespace + "/httproutes/" + name;
        HttpRequest delReq = HttpRequest.newBuilder(URI.create(itemUrl))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .DELETE()
                .build();
        HttpResponse<String> resp = client.send(delReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() == 404) {
            return false;
        }
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("DELETE HTTPRoute " + name + " -> HTTP " + resp.statusCode() + ": " + truncate(resp.body()));
        }
        return true;
    }

    private Map<String, Object> buildEntryRoute(String tenantCode, String domain) {
        return routeEnvelope(tenantCode + "-entry", tenantCode, domain, List.of(
                redirectRule("/", "/portal/"),
                redirectRule("/protal", "/portal/"),
                redirectRule("/protal/", "/portal/")
        ));
    }

    private Map<String, Object> buildPortalRoute(String tenantCode, String domain) {
        return routeEnvelope(tenantCode + "-portal", tenantCode, domain, List.of(
                redirectRule("/portal", "/portal/"),
                exactRewriteRule("/portal/config.js", "/api/v1/tianquan/portal/config.js", "tianquan-service", 18120),
                prefixRewriteRule("/portal", "/", "portal-web-path", 8080)
        ));
    }

    private Map<String, Object> buildTianquanRoute(String tenantCode, String domain) {
        return routeEnvelope(tenantCode + "-tianquan", tenantCode, domain, List.of(
                redirectRule("/tianquan", "/tianquan/"),
                prefixRewriteRule("/tianquan/api", "/api", "tianquan-service", 18120),
                prefixRewriteRule("/tianquan/oauth2", "/oauth2", "tianquan-service", 18120),
                prefixRewriteRule("/tianquan/.well-known", "/.well-known", "tianquan-service", 18120),
                prefixRewriteRule("/tianquan", "/", "tianquan-web", 8080)
        ));
    }

    Map<String, Object> buildAppRoute(String tenantCode, String appCode, String domain) {
        return switch (appCode) {
            case "tianshu" -> routeEnvelope(tenantCode + "-tianshu", tenantCode, domain, List.of(
                    redirectRule("/tianshu", "/tianshu/"),
                    prefixRewriteRule("/tianshu/api", "/api", "tianshu-admin-http", 18080, tianshuUpstreamHost),
                    prefixRewriteRule("/tianshu", "/", "tianshu-web-path", 8080)
            ));
            case "yuheng" -> routeEnvelope(tenantCode + "-yuheng", tenantCode, domain, List.of(
                    redirectRule("/yuheng", "/yuheng/"),
                    prefixRewriteRule("/yuheng/api", "/api", "yuheng-admin", 8080, yuhengUpstreamHost),
                    prefixRewriteRule("/yuheng", "/", "yuheng-web-path", 8080)
            ));
            case "yaoguang" -> routeEnvelope(tenantCode + "-yaoguang", tenantCode, domain, List.of(
                    redirectRule("/yaoguang", "/yaoguang/"),
                    prefixRewriteRule("/yaoguang/api", "/api", "yaoguang-public", 80, yaoguangUpstreamHost),
                    prefixRewriteRule("/yaoguang", "/", "yaoguang-web-path", 8080)
            ));
            case "tianji" -> routeEnvelope(tenantCode + "-tianji", tenantCode, domain, List.of(
                    redirectRule("/tianji", "/tianji/"),
                    prefixRewriteRule("/tianji/api/tianji/v1/agent-runs", "/api/tianji/v1/agent-runs", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v1/agent-sessions", "/api/tianji/v1/agent-sessions", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v1/memories", "/api/tianji/v1/memories", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v1/agent-process-dispatches", "/api/tianji/v1/agent-process-dispatches", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v1/agent-checkpoints", "/api/tianji/v1/agent-checkpoints", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v2/agent-definitions", "/api/tianji/v2/agent-definitions", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji/v2/agent-process-dispatches", "/api/tianji/v2/agent-process-dispatches", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/tianji", "/api/tianji", "tianji-process-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api/v1/process", "/api/v1/process", "tianji-process-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji/api", "/api", "tianji-agent-api", 8080, tianjiUpstreamHost),
                    prefixRewriteRule("/tianji", "/", "tianji-web-path", 8080)
            ));
            case "tianxuan" -> routeEnvelope(tenantCode + "-tianxuan", tenantCode, domain, List.of(
                    redirectRule("/tianxuan", "/tianxuan/"),
                    prefixRewriteRule("/tianxuan/api", "/api", "tianxuan-service", 8080),
                    prefixRewriteRule("/tianxuan", "/", "tianxuan-web-path", 8080)
            ));
            case "chuanshe" -> routeEnvelope(tenantCode + "-chuanshe", tenantCode, domain, List.of(
                    redirectRule("/chuanshe", "/chuanshe/"),
                    prefixRewriteRule("/chuanshe/api", "/api", "chuanshe-service", 8080),
                    prefixRewriteRule("/chuanshe", "/", "chuanshe-web-path", 8080)
            ));
            case "zongren" -> routeEnvelope(tenantCode + "-zongren", tenantCode, domain, List.of(
                    redirectRule("/zongren", "/zongren/"),
                    prefixRewriteRule("/zongren/api", "/api", "zongren-service", 8080),
                    prefixRewriteRule("/zongren/oauth2", "/oauth2", "zongren-service", 8080),
                    prefixRewriteRule("/zongren/.well-known", "/.well-known", "zongren-service", 8080),
                    prefixRewriteRule("/zongren", "/", "zongren-web-path", 8080)
            ));
            case "bodu" -> routeEnvelope(tenantCode + "-bodu", tenantCode, domain, List.of(
                    redirectRule("/bodu", "/bodu/"),
                    prefixRewriteRule("/bodu/api", "/api", "bodu-service", 8080),
                    prefixRewriteRule("/bodu", "/", "bodu-web-path", 8080)
            ));
            case "liesi" -> routeEnvelope(tenantCode + "-liesi", tenantCode, domain, List.of(
                    redirectRule("/liesi", "/liesi/"),
                    prefixRewriteRule("/liesi/api", "/api", "liesi-service", 8080),
                    prefixRewriteRule("/liesi", "/", "liesi-web-path", 8080)
            ));
            default -> throw new IllegalArgumentException("Unsupported app route: " + appCode);
        };
    }

    private Map<String, Object> routeEnvelope(String name, String tenantCode, String domain, List<Map<String, Object>> rules) {
        Map<String, Object> labels = new LinkedHashMap<>();
        labels.put("app.kubernetes.io/managed-by", "tianquan-gateway-sync");
        labels.put("stellar.io/tenant-code", tenantCode);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("name", name);
        metadata.put("namespace", namespace);
        metadata.put("labels", labels);

        Map<String, Object> parentRef = new LinkedHashMap<>();
        parentRef.put("group", "gateway.networking.k8s.io");
        parentRef.put("kind", "Gateway");
        parentRef.put("name", gatewayName);
        parentRef.put("namespace", namespace);
        parentRef.put("sectionName", sectionName);

        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("hostnames", List.of(domain));
        spec.put("parentRefs", List.of(parentRef));
        spec.put("rules", rules);

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("apiVersion", "gateway.networking.k8s.io/v1");
        root.put("kind", "HTTPRoute");
        root.put("metadata", metadata);
        root.put("spec", spec);
        return root;
    }

    private Map<String, Object> redirectRule(String exactPath, String targetPath) {
        return Map.of(
                "matches", List.of(
                        Map.of("method", "GET", "path", Map.of("type", "Exact", "value", exactPath)),
                        Map.of("method", "HEAD", "path", Map.of("type", "Exact", "value", exactPath))
                ),
                "filters", List.of(Map.of(
                        "type", "RequestRedirect",
                        "requestRedirect", Map.of(
                                "statusCode", 302,
                                "path", Map.of("type", "ReplaceFullPath", "replaceFullPath", targetPath)
                        )
                ))
        );
    }

    private Map<String, Object> exactRewriteRule(String exactPath, String replaceFullPath, String svcName, int port) {
        return Map.of(
                "matches", List.of(
                        Map.of("method", "GET", "path", Map.of("type", "Exact", "value", exactPath)),
                        Map.of("method", "HEAD", "path", Map.of("type", "Exact", "value", exactPath))
                ),
                "filters", List.of(Map.of(
                        "type", "URLRewrite",
                        "urlRewrite", Map.of("path", Map.of("type", "ReplaceFullPath", "replaceFullPath", replaceFullPath))
                )),
                "backendRefs", List.of(Map.of(
                        "group", "",
                        "kind", "Service",
                        "name", svcName,
                        "namespace", namespace,
                        "port", port,
                        "weight", 1
                ))
        );
    }

    private Map<String, Object> prefixRewriteRule(String prefix, String replacePrefix, String svcName, int port) {
        return prefixRewriteRule(prefix, replacePrefix, svcName, port, null);
    }

    private Map<String, Object> prefixRewriteRule(
            String prefix, String replacePrefix, String svcName, int port, String rewriteHostname) {
        Map<String, Object> urlRewrite = new LinkedHashMap<>();
        if (rewriteHostname != null && !rewriteHostname.isBlank()) {
            urlRewrite.put("hostname", rewriteHostname);
        }
        urlRewrite.put("path", Map.of("type", "ReplacePrefixMatch", "replacePrefixMatch", replacePrefix));
        return Map.of(
                "matches", List.of(Map.of("path", Map.of("type", "PathPrefix", "value", prefix))),
                "filters", List.of(Map.of(
                        "type", "URLRewrite",
                        "urlRewrite", urlRewrite
                )),
                "backendRefs", List.of(Map.of(
                        "group", "",
                        "kind", "Service",
                        "name", svcName,
                        "namespace", namespace,
                        "port", port,
                        "weight", 1
                ))
        );
    }

    private HttpClient getOrCreateClient() throws Exception {
        HttpClient local = this.k8sClient;
        if (local != null) return local;
        synchronized (this) {
            if (this.k8sClient != null) return this.k8sClient;
            HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
            Path caPath = Path.of(SA_CA_PATH);
            if (Files.exists(caPath)) {
                byte[] pem = Files.readAllBytes(caPath);
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                int idx = 0;
                for (Certificate cert : cf.generateCertificates(new ByteArrayInputStream(pem))) {
                    ks.setCertificateEntry("k8s-ca-" + (++idx), cert);
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                SSLContext ssl = SSLContext.getInstance("TLS");
                ssl.init(null, tmf.getTrustManagers(), null);
                builder.sslContext(ssl);
            }
            this.k8sClient = builder.build();
            return this.k8sClient;
        }
    }

    private String resolveK8sApiBase() {
        String host = System.getenv("KUBERNETES_SERVICE_HOST");
        String port = System.getenv("KUBERNETES_SERVICE_PORT");
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("KUBERNETES_SERVICE_HOST is not set");
        }
        String effPort = (port == null || port.isBlank()) ? "443" : port.trim();
        return "https://" + (host.contains(":") ? "[" + host + "]" : host) + ":" + effPort;
    }

    private String sanitizeName(String code) {
        return code == null ? "" : code.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9-]", "-");
    }

    private String truncate(String s) {
        if (s == null) return "";
        return s.length() <= 240 ? s : s.substring(0, 240) + "...";
    }
}

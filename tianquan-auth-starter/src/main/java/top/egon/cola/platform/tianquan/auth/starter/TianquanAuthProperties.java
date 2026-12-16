package top.egon.cola.platform.tianquan.auth.starter;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Configuration properties for unified Tianquan JWT verification, Redis channel session table,
 * and OAuth2 client_credentials token acquisition.
 */
@Data
@ConfigurationProperties(prefix = "tianquan.auth")
public class TianquanAuthProperties {

    private boolean enabled = true;
    private String issuer = "https://tianquan.stellar.internal";
    private String jwksUri = "http://tianquan-service.ziwei-test.svc.cluster.local:18120/oauth2/jwks";
    private String tokenUri = "http://tianquan-service.ziwei-test.svc.cluster.local:18120/oauth2/token";
    private String audience = "";
    private String trustCertPath = "/etc/stellar/trust/ca.crt";
    private Duration clockSkew = Duration.ofSeconds(30);
    private Duration jwksCacheTtl = Duration.ofMinutes(10);
    private Duration jwksRefreshMinInterval = Duration.ofSeconds(5);

    private final RedisProperties redis = new RedisProperties();
    private final ClientProperties client = new ClientProperties();
    private final DataScopeProperties dataScope = new DataScopeProperties();

    public String resolveBaseUrl() {
        if (dataScope.getBaseUrl() != null && !dataScope.getBaseUrl().isBlank()) {
            return stripTrailingSlash(dataScope.getBaseUrl().trim());
        }
        String uri = jwksUri != null && !jwksUri.isBlank() ? jwksUri.trim() : tokenUri;
        if (uri == null || uri.isBlank()) {
            return "http://tianquan-service.ziwei-test.svc.cluster.local:18120";
        }
        for (String suffix : new String[]{
                "/api/v1/tianquan/oauth2/jwks",
                "/api/v1/tianquan/oauth2/token",
                "/oauth2/jwks",
                "/oauth2/token",
                "/.well-known/jwks.json"
        }) {
            if (uri.endsWith(suffix)) {
                return stripTrailingSlash(uri.substring(0, uri.length() - suffix.length()));
            }
        }
        return stripTrailingSlash(uri);
    }

    private static String stripTrailingSlash(String raw) {
        String out = raw;
        while (out.endsWith("/")) {
            out = out.substring(0, out.length() - 1);
        }
        return out;
    }

    @Data
    public static class DataScopeProperties {
        private boolean enabled = true;
        private String appCode = "";
        private String baseUrl = "";
        private Duration cacheTtl = Duration.ofSeconds(5);
        private boolean failClosed = true;
    }

    @Data
    public static class RedisProperties {
        private boolean enabled = false;
        private boolean cluster = true;
        private boolean ssl = true;
        private String host = "redis-test-leader.data-test.svc.cluster.local";
        private int port = 6379;
        private String username = "";
        private String password = "";
        private String trustCertPath = "/etc/stellar/trust/ca.crt";
        private String keyPrefix = "tq:auth:sess";
        private int poolSize = 8;
        private int minIdleSize = 2;
    }

    @Data
    public static class ClientProperties {
        private String clientId = "";
        private String clientSecret = "";
        private List<String> defaultScopes = new ArrayList<>();
    }
}

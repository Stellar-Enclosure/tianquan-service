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

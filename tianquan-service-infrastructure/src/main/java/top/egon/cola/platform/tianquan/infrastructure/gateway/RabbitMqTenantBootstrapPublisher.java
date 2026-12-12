package top.egon.cola.platform.tianquan.infrastructure.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rabbitmq.client.AMQP;
import com.rabbitmq.client.BuiltinExchangeType;
import com.rabbitmq.client.Channel;
import com.rabbitmq.client.Connection;
import com.rabbitmq.client.ConnectionFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.domain.gateway.TenantBootstrapPublisher;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Date;
import java.util.Map;

@Component
public class RabbitMqTenantBootstrapPublisher implements TenantBootstrapPublisher {

    private static final Logger log = LoggerFactory.getLogger(RabbitMqTenantBootstrapPublisher.class);

    private final boolean enabled;
    private final String host;
    private final int port;
    private final String virtualHost;
    private final String username;
    private final String password;
    private final boolean sslEnabled;
    private final boolean verifyHostname;
    private final String caCertPath;
    private final String exchangeName;
    private final boolean declareExchange;
    private final ObjectMapper objectMapper;
    private volatile SSLContext cachedSslContext;

    public RabbitMqTenantBootstrapPublisher(
            @Value("${tianquan.rabbitmq.enabled:false}") boolean explicitEnabled,
            @Value("${spring.rabbitmq.host:}") String host,
            @Value("${spring.rabbitmq.port:5671}") int port,
            @Value("${spring.rabbitmq.virtual-host:stellar-test}") String virtualHost,
            @Value("${spring.rabbitmq.username:}") String username,
            @Value("${spring.rabbitmq.password:}") String password,
            @Value("${spring.rabbitmq.ssl.enabled:true}") boolean sslEnabled,
            @Value("${spring.rabbitmq.ssl.verify-hostname:true}") boolean verifyHostname,
            @Value("${tianquan.rabbitmq.ca-cert:/etc/stellar/trust/ca.crt}") String caCertPath,
            @Value("${tianquan.rabbitmq.tenant-bootstrap-exchange:stellar.tenant.bootstrap.fanout}") String exchangeName,
            @Value("${tianquan.rabbitmq.declare-exchange:false}") boolean declareExchange,
            ObjectMapper objectMapper
    ) {
        this.host = host == null ? "" : host.trim();
        this.enabled = explicitEnabled || !this.host.isEmpty();
        this.port = port;
        this.virtualHost = (virtualHost == null || virtualHost.isBlank()) ? "/" : virtualHost.trim();
        this.username = username == null ? "" : username.trim();
        this.password = password == null ? "" : password;
        this.sslEnabled = sslEnabled;
        this.verifyHostname = verifyHostname;
        this.caCertPath = caCertPath == null ? "" : caCertPath.trim();
        this.exchangeName = (exchangeName == null || exchangeName.isBlank())
                ? "stellar.tenant.bootstrap.fanout"
                : exchangeName.trim();
        this.declareExchange = declareExchange;
        this.objectMapper = objectMapper;
    }

    @Override
    public String exchangeName() {
        return exchangeName;
    }

    @Override
    public boolean isEnabled() {
        return enabled && !host.isEmpty();
    }

    @Override
    public PublishReceipt publish(String eventId, Map<String, Object> payload) {
        if (!isEnabled()) {
            return new PublishReceipt(
                    "SKIPPED",
                    "本地/测试模式未配置 RabbitMQ 连接，初始化事件已持久化落库待消费",
                    exchangeName
            );
        }
        try {
            ConnectionFactory factory = buildConnectionFactory();
            byte[] body = objectMapper.writeValueAsBytes(payload);
            AMQP.BasicProperties props = new AMQP.BasicProperties.Builder()
                    .contentType("application/json")
                    .contentEncoding("UTF-8")
                    .deliveryMode(2)
                    .messageId(eventId)
                    .type("stellar.tenant.bootstrap.requested.v1")
                    .timestamp(new Date())
                    .build();

            try (Connection conn = factory.newConnection("tianquan-tenant-bootstrap");
                 Channel ch = conn.createChannel()) {
                if (declareExchange) {
                    ch.exchangeDeclare(exchangeName, BuiltinExchangeType.FANOUT, true);
                }
                ch.confirmSelect();
                ch.basicPublish(exchangeName, "", props, body);
                ch.waitForConfirmsOrDie(5_000L);
            }
            return new PublishReceipt(
                    "PUBLISHED",
                    "已通过 RabbitMQ Fanout 交换机 " + exchangeName + " 向全局下游服务广播初始化消息",
                    exchangeName
            );
        } catch (Exception ex) {
            log.warn("Failed to publish tenant bootstrap event {} to RabbitMQ exchange {}: {}",
                    eventId, exchangeName, ex.getMessage());
            return new PublishReceipt(
                    "FAILED",
                    "RabbitMQ 广播投递失败: " + ex.getMessage(),
                    exchangeName
            );
        }
    }

    private ConnectionFactory buildConnectionFactory() throws Exception {
        ConnectionFactory factory = new ConnectionFactory();
        factory.setHost(host);
        factory.setPort(port);
        factory.setVirtualHost(virtualHost);
        if (!username.isEmpty()) {
            factory.setUsername(username);
        }
        if (!password.isEmpty()) {
            factory.setPassword(password);
        }
        factory.setConnectionTimeout(5_000);
        factory.setHandshakeTimeout(5_000);
        factory.setAutomaticRecoveryEnabled(false);
        if (sslEnabled) {
            factory.useSslProtocol(resolveSslContext());
            if (verifyHostname) {
                factory.enableHostnameVerification();
            }
        }
        return factory;
    }

    private SSLContext resolveSslContext() throws Exception {
        SSLContext local = this.cachedSslContext;
        if (local != null) return local;
        synchronized (this) {
            if (this.cachedSslContext != null) return this.cachedSslContext;
            SSLContext ssl = SSLContext.getInstance("TLS");
            if (!caCertPath.isEmpty() && Files.exists(Path.of(caCertPath))) {
                byte[] pem = Files.readAllBytes(Path.of(caCertPath));
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                int idx = 0;
                for (Certificate cert : cf.generateCertificates(new ByteArrayInputStream(pem))) {
                    ks.setCertificateEntry("rabbit-ca-" + (++idx), cert);
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                ssl.init(null, tmf.getTrustManagers(), null);
            } else {
                ssl.init(null, null, null);
            }
            this.cachedSslContext = ssl;
            return ssl;
        }
    }
}

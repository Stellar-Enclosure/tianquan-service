package top.egon.cola.platform.tianquan.domain.gateway;

import java.util.Map;

/**
 * Publishes tenant data-initialization broadcast messages (e.g. via RabbitMQ Fanout exchange)
 * so all downstream business microservices can subscribe and initialize default tenant data.
 */
public interface TenantBootstrapPublisher {

    String exchangeName();

    boolean isEnabled();

    PublishReceipt publish(String eventId, Map<String, Object> payload);

    record PublishReceipt(String status, String message, String exchangeName) {}
}

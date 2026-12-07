package top.egon.cola.platform.tianquan.jianshen.admin.config.security;

import jakarta.servlet.ServletException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import lombok.extern.slf4j.Slf4j;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.ValveBase;
import org.apache.catalina.valves.RemoteIpValve;
import org.apache.coyote.http11.Http11NioProtocol;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.boot.web.server.autoconfigure.ServerProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressReceiverEnum;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressTransportVO;

/** Installs the dedicated connector and captures transport facts before servlet forwarding. */
@Slf4j
@Configuration(value = "tianquanTenantIngressConfiguration", proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "egon.cola.platform.tianquan.shoubing", name = "enabled", havingValue = "true")
public class TianquanTenantIngressConfiguration {
    @Bean("tianquanTenantIngressConfigurationCustomizer")
    @ConditionalOnProperty(prefix = "egon.cola.platform.tianquan.shoubing.tenant-ingress", name = "receiver", havingValue = "JIANSHEN")
    @Order(Ordered.LOWEST_PRECEDENCE)
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> tenantIngressCustomizer(
            TenantIngressProperties properties, ServerProperties server) {
        return factory -> configure(factory, properties,
                server.getForwardHeadersStrategy());
    }

    static void configure(TomcatServletWebServerFactory factory, TenantIngressProperties properties, ServerProperties.ForwardHeadersStrategy forwarding) {
        if (factory.getPort() == TenantIngressProperties.PORT
                || factory.getAdditionalConnectors().stream().anyMatch(
                        connector -> connector.getPort() == TenantIngressProperties.PORT)) {
            throw new IllegalStateException("TENANT_INGRESS_CONNECTOR_CONFLICT");
        }
        Connector entry = null;
        if (properties.isEnabled()) {
            if (properties.getReceiver() != TenantIngressReceiverEnum.JIANSHEN
                    || forwarding != ServerProperties.ForwardHeadersStrategy.NONE
                    || factory.getEngineValves().stream().anyMatch(RemoteIpValve.class::isInstance)) {
                throw new IllegalStateException("TENANT_INGRESS_TRANSPORT_CONFIGURATION_INVALID");
            }
            var protocol = new Http11NioProtocol();
            if (factory.getAddress() != null) {
                protocol.setAddress(factory.getAddress());
            }
            entry = new Connector(protocol);
            entry.setPort(TenantIngressProperties.PORT);
            entry.setScheme("http");
            entry.setSecure(false);
            entry.setEncodedSolidusHandling("reject");
            entry.setEncodedReverseSolidusHandling("reject");
            entry.setRejectSuspiciousURIs(true);
            factory.addAdditionalConnectors(entry);
        }
        final Connector tenantEntry = entry;
        var capture = new ValveBase(true) {
            @Override
            public void invoke(Request request, Response response) throws IOException, ServletException {
                TenantIngressTransportVO.capture(request.getRequest(),
                        tenantEntry != null && request.getConnector() == tenantEntry,
                        request.getLocalPort(), request.getPeerAddr(),
                        Collections.list(request.getCoyoteRequest().getMimeHeaders().values("host")));
                getNext().invoke(request, response);
            }
        };
        var valves = new ArrayList<>(factory.getEngineValves());
        valves.addFirst(capture);
        factory.setEngineValves(valves);
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.support.security;

import jakarta.servlet.ServletException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import org.apache.catalina.Valve;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.RemoteIpValve;
import org.apache.catalina.valves.ValveBase;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.server.autoconfigure.ServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressTransportVO;

@Configuration(value = "shoubingTenantIngressConnectorConfiguration", proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "egon.cola.platform.tianquan.shoubing.tenant-ingress", name = "enabled", havingValue = "true")
public class ShoubingTenantIngressConnectorConfiguration {
    private static final int INGRESS_PORT = 18128;

    @Bean("shoubingTenantIngressConnectorCustomizer")
    @Order(Ordered.LOWEST_PRECEDENCE)
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> tenantIngressConnector(ServerProperties serverProperties) {
        if (serverProperties.getForwardHeadersStrategy() != ServerProperties.ForwardHeadersStrategy.NONE) {
            throw new IllegalStateException("TENANT_INGRESS_FORWARD_HEADERS_MUST_BE_DISABLED");
        }
        return factory -> {
            if (factory.getEngineValves().stream().anyMatch(RemoteIpValve.class::isInstance)) {
                throw new IllegalStateException("TENANT_INGRESS_FORWARD_HEADERS_MUST_BE_DISABLED");
            }
            var connector = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
            connector.setScheme("http");
            connector.setSecure(false);
            connector.setPort(INGRESS_PORT);
            factory.addAdditionalConnectors(connector);
            var valves = new ArrayList<Valve>(factory.getEngineValves().size() + 1);
            valves.add(new ValveBase(true) {
                @Override
                public void invoke(Request request, Response response) throws IOException, ServletException {
                    TenantIngressTransportVO.capture(request, request.getConnector() == connector, request.getLocalPort(),
                            request.getPeerAddr(), Collections.list(request.getCoyoteRequest().getMimeHeaders().values("host")));
                    getNext().invoke(request, response);
                }
            });
            valves.addAll(factory.getEngineValves());
            factory.setEngineValves(valves);
        };
    }
}

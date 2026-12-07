package top.egon.cola.platform.tianquan.jianshen.admin.config.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.RemoteIpValve;
import org.apache.catalina.valves.ValveBase;
import org.apache.commons.logging.LogFactory;
import org.apache.coyote.http11.Http11NioProtocol;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.tomcat.SslConnectorCustomizer;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.boot.web.server.autoconfigure.ServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.controller.AuthorizationProvisionController;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Map;

/** Direct TLS ingress for the internal authorization owner operation. */
@Configuration(value = "authorizationProvisionConnectorConfiguration", proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = AuthorizationProvisionConnectorConfiguration.PREFIX, name = "enabled", havingValue = "true")
public class AuthorizationProvisionConnectorConfiguration {

    static final String PREFIX = "egon.tianquan-jianshen.tenant-ingress-owner-connector";
    static final int PORT = 18443;
    private static final String TRANSPORT_ATTRIBUTE = AuthorizationProvisionConnectorConfiguration.class.getName();
    private static final Object ACCEPTED_TRANSPORT = new Object();
    private static final String PATH = AuthorizationProvisionController.PATH;

    @Bean("authorizationProvisionConnectorCustomizer")
    @Order(Ordered.LOWEST_PRECEDENCE)
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> ownerTlsCustomizer(ServerProperties server, SslBundles bundles,
            @Value("${" + PREFIX + ".host}") String host, @Value("${" + PREFIX + ".ssl-bundle}") String bundle) {
        return factory -> configure(factory, server.getForwardHeadersStrategy(), host, bundles.getBundle(bundle));
    }

    static void configure(TomcatServletWebServerFactory factory, ServerProperties.ForwardHeadersStrategy forwarding,
            String host, SslBundle bundle) {
        if (factory.getPort() == PORT || factory.getAdditionalConnectors().stream().anyMatch(connector -> connector.getPort() == PORT)
                || forwarding != ServerProperties.ForwardHeadersStrategy.NONE
                || factory.getEngineValves().stream().anyMatch(RemoteIpValve.class::isInstance)
                || host == null || host.length() > 253 || !host.matches("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
                    + "(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+") || bundle == null) {
            throw new IllegalStateException("AUTHORIZATION_PROVISION_CONNECTOR_CONFIGURATION_INVALID");
        }

        var protocol = new Http11NioProtocol();
        if (factory.getAddress() != null) protocol.setAddress(factory.getAddress());
        protocol.setMinSpareThreads(2);
        protocol.setMaxThreads(8);
        protocol.setMaxConnections(32);
        protocol.setAcceptCount(16);
        protocol.setConnectionTimeout(5_000);
        protocol.setKeepAliveTimeout(5_000);
        protocol.setMaxKeepAliveRequests(16);
        var ownerConnector = new Connector(protocol);
        ownerConnector.setPort(PORT);
        ownerConnector.setEncodedSolidusHandling("reject");
        ownerConnector.setEncodedReverseSolidusHandling("reject");
        ownerConnector.setRejectSuspiciousURIs(true);
        new SslConnectorCustomizer(LogFactory.getLog(AuthorizationProvisionConnectorConfiguration.class),
                ownerConnector, Ssl.ClientAuth.NONE).customize(bundle, Map.of());
        factory.addAdditionalConnectors(ownerConnector);

        String authority = host + ":" + PORT;
        var ownerValve = new ValveBase(true) {
            @Override
            public void invoke(Request request, Response response) throws IOException, ServletException {
                var coyote = request.getCoyoteRequest();
                boolean exactPath = PATH.equals(coyote.requestURI().toString());
                if (request.getConnector() != ownerConnector) {
                    if (exactPath) response.sendError(HttpServletResponse.SC_FORBIDDEN);
                    else getNext().invoke(request, response);
                    return;
                }
                var hosts = coyote.getMimeHeaders().values("host");
                String actualHost = hosts.hasMoreElements() ? hosts.nextElement() : null;
                if (!request.isSecure() || !exactPath || !"POST".equals(request.getMethod()) || !coyote.queryString().isNull()
                        || !"HTTP/1.1".equals(coyote.protocol().toString()) || hosts.hasMoreElements()
                        || !(host.equals(actualHost) || authority.equals(actualHost))) {
                    response.sendError(HttpServletResponse.SC_FORBIDDEN);
                    return;
                }

                var servletRequest = request.getRequest();
                servletRequest.setAttribute(TRANSPORT_ATTRIBUTE, ACCEPTED_TRANSPORT);
                try {
                    getNext().invoke(request, response);
                } finally {
                    servletRequest.removeAttribute(TRANSPORT_ATTRIBUTE);
                }
            }
        };
        var valves = new ArrayList<>(factory.getEngineValves());
        valves.addFirst(ownerValve);
        factory.setEngineValves(valves);
    }

    public static boolean isOwnerTransport(HttpServletRequest request) {
        return request.getAttribute(TRANSPORT_ATTRIBUTE) == ACCEPTED_TRANSPORT;
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.support.security;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.catalina.Valve;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.connector.Request;
import org.apache.catalina.connector.Response;
import org.apache.catalina.valves.RemoteIpValve;
import org.apache.catalina.valves.ValveBase;
import org.apache.commons.logging.LogFactory;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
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
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO;

/** Private transport for provisioning. The existing OAuth filter still authenticates every owner call. */
@Configuration(value = "shoubingOwnerTlsConnectorConfiguration", proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = ShoubingOwnerTlsConnectorConfiguration.PREFIX, name = "enabled", havingValue = "true")
public class ShoubingOwnerTlsConnectorConfiguration {
    static final String PREFIX = "egon.tianquan-shoubing.tenant-ingress-owner-connector";
    private static final int OWNER_PORT = 18443;
    private static final String ATTRIBUTE = ShoubingOwnerTlsConnectorConfiguration.class.getName() + ".ownerTransport";
    private static final Object TRUSTED_OWNER_TRANSPORT = new Object();
    private static final String DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    private static final Pattern SERVICE_HOST = Pattern.compile("(?=.{1,253}$)(?:" + DNS_LABEL + "\\.)+" + DNS_LABEL);
    private static final List<String> OWNER_TLS_PROTOCOLS = List.of("TLSv1.3", "TLSv1.2");
    private static final Set<String> OWNER_PATHS = Set.of(
            TenantIngressIdentityProvisionDTO.VALIDATE_PATH,
            TenantIngressIdentityProvisionDTO.EXECUTE_PATH,
            TenantIngressIdentityProvisionDTO.VERIFY_PATH);

    @Bean("shoubingOwnerTlsConnectorCustomizer")
    @Order(Ordered.LOWEST_PRECEDENCE)
    WebServerFactoryCustomizer<TomcatServletWebServerFactory> ownerTlsConnector(
            ServerProperties serverProperties, SslBundles bundles,
            @Value("${" + PREFIX + ".host:}") String ownerHost,
            @Value("${" + PREFIX + ".ssl-bundle:tenant-entry-control}") String bundleName) {
        if (serverProperties.getForwardHeadersStrategy() != ServerProperties.ForwardHeadersStrategy.NONE) {
            throw new IllegalStateException("TENANT_INGRESS_OWNER_FORWARD_HEADERS_MUST_BE_DISABLED");
        }
        if (!SERVICE_HOST.matcher(ownerHost).matches() || bundleName.isBlank() || !bundleName.equals(bundleName.strip())) {
            throw new IllegalArgumentException("TENANT_INGRESS_OWNER_TLS_CONFIGURATION_INVALID");
        }
        var bundle = bundles.getBundle(bundleName);
        return factory -> {
            if (factory.getEngineValves().stream().anyMatch(RemoteIpValve.class::isInstance)) {
                throw new IllegalStateException("TENANT_INGRESS_OWNER_FORWARD_HEADERS_MUST_BE_DISABLED");
            }
            var connector = new Connector(TomcatServletWebServerFactory.DEFAULT_PROTOCOL);
            connector.setPort(OWNER_PORT);
            var protocol = (AbstractHttp11Protocol<?>) connector.getProtocolHandler();
            protocol.setMaxThreads(8);
            protocol.setMinSpareThreads(2);
            protocol.setMaxConnections(32);
            protocol.setAcceptCount(16);
            protocol.setConnectionTimeout(5_000);
            protocol.setKeepAliveTimeout(5_000);
            protocol.setMaxKeepAliveRequests(16);
            new SslConnectorCustomizer(LogFactory.getLog(ShoubingOwnerTlsConnectorConfiguration.class),
                    connector, Ssl.ClientAuth.NONE).customize(bundle, Map.of());
            for (var sslHost : protocol.findSslHostConfigs()) {
                var protocols = OWNER_TLS_PROTOCOLS.stream().filter(sslHost.getProtocols()::contains).toList();
                if (protocols.isEmpty()) {
                    throw new IllegalArgumentException("TENANT_INGRESS_OWNER_TLS_PROTOCOLS_INVALID");
                }
                sslHost.setProtocols(String.join(",", protocols));
            }
            factory.addAdditionalConnectors(connector);
            var valves = new ArrayList<Valve>(factory.getEngineValves().size() + 1);
            valves.add(new OwnerTransportValve(connector, ownerHost));
            valves.addAll(factory.getEngineValves());
            factory.setEngineValves(valves);
        };
    }

    public static boolean hasTrustedOwnerTransport(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) == TRUSTED_OWNER_TRANSPORT;
    }

    static void markTrustedOwnerTransport(HttpServletRequest request) {
        request.setAttribute(ATTRIBUTE, TRUSTED_OWNER_TRANSPORT);
    }

    private static final class OwnerTransportValve extends ValveBase {
        private final Connector owner;
        private final String host;
        private final String authority;

        private OwnerTransportValve(Connector owner, String host) {
            super(true);
            this.owner = owner;
            this.host = host;
            this.authority = host + ":" + OWNER_PORT;
        }

        @Override
        public void invoke(Request request, Response response) throws IOException, ServletException {
            request.removeAttribute(ATTRIBUTE);
            if (request.getConnector() != owner) {
                getNext().invoke(request, response);
                return;
            }
            var wire = request.getCoyoteRequest();
            String path = wire.requestURI().toString();
            var hosts = Collections.list(wire.getMimeHeaders().values("host"));
            if (!request.isSecure() || !"HTTP/1.1".equals(wire.protocol().toString())
                    || !"POST".equals(wire.method().toString()) || !wire.queryString().isNull()
                    || path == null || !OWNER_PATHS.contains(path)
                    || hosts.size() != 1 || !host.equals(hosts.getFirst()) && !authority.equals(hosts.getFirst())) {
                response.setStatus(HttpServletResponse.SC_NOT_FOUND);
                response.setHeader("Cache-Control", "no-store");
                response.setContentLength(0);
                return;
            }
            markTrustedOwnerTransport(request);
            try {
                getNext().invoke(request, response);
            } finally {
                request.removeAttribute(ATTRIBUTE);
            }
        }
    }
}

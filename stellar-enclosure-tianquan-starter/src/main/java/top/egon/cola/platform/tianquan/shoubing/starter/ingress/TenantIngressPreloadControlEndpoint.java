package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import jakarta.validation.ConstraintViolationException;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.SSLContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressProperties.ControlProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressPreloadAckQueryDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressPreloadAckResult;

/** Owns the isolated TLS listener. It has no route into the application servlet or OAuth server. */
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
final class TenantIngressPreloadControlEndpoint implements AutoCloseable {
    static final int PORT = 18_129;
    static final String ACK_PATH = "/internal/v1/tenant-ingress/preload-acks:resolve";
    static final String STARTUP_PATH = "/internal/v1/tenant-ingress/startup";
    private static final int MAX_REQUEST_BYTES = 256 * 1024;
    private static final int MAX_TUPLES = 1_000;
    private static final String HOST_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    private static final Pattern DNS_HOST = Pattern.compile(HOST_LABEL + "(?:[.]" + HOST_LABEL + ")+");

    private final InetSocketAddress bind;
    private final String controlHost;
    private final SSLContext ssl;
    private final TenantIngressReceiverEnum receiver;
    private final String instanceId;
    private final TenantIngressSnapshotLeaseStore store;
    private final TenantIngressControlAuthentication authentication;
    private final ValidationUtils validation;
    private final ObjectMapper mapper;
    private HttpsServer listener;
    private ThreadPoolExecutor executor;

    static TenantIngressPreloadControlEndpoint create(TenantIngressProperties properties, SSLContext ssl,
            TenantIngressSnapshotPoller poller, TenantIngressSnapshotLeaseStore store,
            TenantIngressControlAuthentication authentication, ValidationUtils validation, ObjectMapper mapper) {
        ControlProperties control = properties.getControl();
        String host = control.getHost();
        String instance = poller.instanceId();
        if (host == null || host.length() > 253 || !DNS_HOST.matcher(host).matches() || control.getBindAddress() == null
                || properties.getReceiver() == null || instance == null) {
            throw new IllegalArgumentException("Tenant ingress control requires a fixed DNS name and a receiver Pod identity");
        }
        InetAddress address = InetAddress.ofLiteral(control.getBindAddress());
        return new TenantIngressPreloadControlEndpoint(new InetSocketAddress(address, PORT), host, ssl,
                properties.getReceiver(), instance, store, authentication, validation, mapper);
    }

    synchronized void start() throws IOException {
        if (listener != null) {
            return;
        }
        var server = HttpsServer.create(bind, 32);
        var workers = new ThreadPoolExecutor(2, 8, 30, TimeUnit.SECONDS, new ArrayBlockingQueue<>(32),
                Thread.ofPlatform().daemon().name("tenant-ingress-control-", 0).factory());
        try {
            server.setExecutor(workers);
            server.setHttpsConfigurator(new HttpsConfigurator(ssl) {
                @Override
                public void configure(HttpsParameters parameters) {
                    var tls = ssl.getDefaultSSLParameters();
                    tls.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                    parameters.setSSLParameters(tls);
                }
            });
            server.createContext("/", exchange -> handle(exchange, server.getAddress().getPort()));
            server.start();
        } catch (RuntimeException unavailable) {
            server.stop(0);
            workers.shutdownNow();
            throw unavailable;
        }
        listener = server;
        executor = workers;
    }

    synchronized int localPort() {
        return listener == null ? -1 : listener.getAddress().getPort();
    }

    static boolean controlPath(String path) {
        return ACK_PATH.equals(path) || STARTUP_PATH.equals(path);
    }

    private void handle(HttpExchange exchange, int port) throws IOException {
        try (exchange) {
            exchange.getResponseHeaders().set(HttpHeaders.CACHE_CONTROL, "no-store");
            String path = exchange.getRequestURI().getRawPath();
            if (!controlPath(path) || !controlAuthority(exchange, port)) {
                reply(exchange, 404);
                return;
            }
            if (exchange.getRequestURI().getRawQuery() != null) {
                reply(exchange, 400);
                return;
            }
            String method = STARTUP_PATH.equals(path) ? "GET" : "POST";
            if (!method.equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set(HttpHeaders.ALLOW, method);
                reply(exchange, 405);
                return;
            }
            if (STARTUP_PATH.equals(path)) {
                startup(exchange);
            } else {
                acknowledge(exchange);
            }
        }
    }

    private boolean controlAuthority(HttpExchange exchange, int port) {
        List<String> values = exchange.getRequestHeaders().get(HttpHeaders.HOST);
        return values != null && values.size() == 1
                && (controlHost.equals(values.getFirst()) || (controlHost + ":" + port).equals(values.getFirst()));
    }

    private void startup(HttpExchange exchange) throws IOException {
        String length = exchange.getRequestHeaders().getFirst(HttpHeaders.CONTENT_LENGTH);
        if ((length != null && !"0".equals(length)) || exchange.getRequestHeaders().containsKey(HttpHeaders.TRANSFER_ENCODING)) {
            reply(exchange, 400);
            return;
        }
        reply(exchange, store.bootstrapReady() ? 204 : 503);
    }

    private void acknowledge(HttpExchange exchange) throws IOException {
        var outcome = authentication.authenticate(exchange.getRequestHeaders().get(HttpHeaders.AUTHORIZATION),
                TenantIngressControlAuthentication.ACK_SCOPE);
        if (outcome != TenantIngressControlAuthentication.OutcomeEnum.AUTHORIZED) {
            if (outcome == TenantIngressControlAuthentication.OutcomeEnum.UNAUTHENTICATED) {
                exchange.getResponseHeaders().set(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            }
            reply(exchange, outcome.status());
            return;
        }
        TenantIngressPreloadAckQueryDTO command;
        try {
            command = readQuery(exchange);
        } catch (IllegalArgumentException | ConstraintViolationException | IOException invalid) {
            reply(exchange, 400);
            return;
        }
        if (!instanceId.startsWith(command.podUid() + ":")) {
            reply(exchange, 409);
            return;
        }
        var preload = store.preloadView(command.known());
        if (preload.isEmpty()) {
            reply(exchange, 503);
            return;
        }
        var view = preload.orElseThrow();
        byte[] bytes = mapper.writeValueAsBytes(new TenantIngressPreloadAckResult(command.nonce(),
                receiverCode(receiver), instanceId, view.remainingMillis(), view.entries()));
        exchange.getResponseHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
    }

    private TenantIngressPreloadAckQueryDTO readQuery(HttpExchange exchange) throws IOException {
        var headers = exchange.getRequestHeaders();
        List<String> contentTypes = headers.get(HttpHeaders.CONTENT_TYPE);
        if (contentTypes == null || contentTypes.size() != 1
                || !MediaType.APPLICATION_JSON.isCompatibleWith(MediaType.parseMediaType(contentTypes.getFirst()))
                || headers.containsKey(HttpHeaders.CONTENT_ENCODING)) {
            throw invalid();
        }
        String length = headers.getFirst(HttpHeaders.CONTENT_LENGTH);
        if (length != null && (length.length() > 8 || Long.parseLong(length) > MAX_REQUEST_BYTES)) {
            throw invalid();
        }
        byte[] bytes = exchange.getRequestBody().readNBytes(MAX_REQUEST_BYTES + 1);
        if (bytes.length > MAX_REQUEST_BYTES) {
            throw invalid();
        }
        var json = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
        JsonNode root = mapper.readerFor(JsonNode.class).with(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).readValue(json);
        if (root == null || !root.isObject() || root.size() != 3 || !root.path("nonce").isTextual()
                || !root.path("podUid").isTextual() || !root.path("known").isArray()
                || root.path("known").size() > MAX_TUPLES) {
            throw invalid();
        }
        var seen = new HashSet<String>();
        for (JsonNode item : root.path("known")) {
            validateTuple(item, seen);
        }
        return validation.validate(mapper.readerFor(TenantIngressPreloadAckQueryDTO.class)
                .with(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).readValue(root.traverse(mapper)));
    }

    private static void validateTuple(JsonNode item, Set<String> seen) {
        if (!item.isObject() || item.size() != 4 || !item.path("host").isTextual() || !item.path("revision").isTextual()
                || !item.path("digest").isTextual() || !item.path("fence").isTextual()) {
            throw invalid();
        }
        String host = item.get("host").textValue();
        String revision = item.get("revision").textValue();
        TenantIngressFormats.positiveLong(revision);
        TenantIngressFormats.positiveLong(item.get("fence").textValue());
        if (!TenantIngressFormats.appHost(host) || !seen.add(host + "/" + revision)) {
            throw invalid();
        }
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("Invalid tenant ingress preload challenge");
    }

    private static String receiverCode(TenantIngressReceiverEnum receiver) {
        return switch (receiver) {
            case SHOUBING -> "SHOUBING";
            case JIANSHEN -> "JIANSHEN";
            case TIANSHU -> "TIANSHU";
            case YUHENG -> "YUHENG";
            case YAOGUANG -> "YAOGUANG";
        };
    }

    private static void reply(HttpExchange exchange, int status) throws IOException {
        exchange.sendResponseHeaders(status, -1);
    }

    @Override
    public synchronized void close() {
        if (listener != null) {
            listener.stop(0);
            executor.shutdownNow();
            listener = null;
            executor = null;
        }
    }
}

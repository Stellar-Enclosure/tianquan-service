package top.egon.cola.platform.tianquan.jianshen.starter.client;

import io.netty.handler.ssl.ClientAuth;
import io.netty.handler.ssl.JdkSslContext;
import reactor.netty.http.client.HttpClient;

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;

/** Target-only transport with retry disabled and a deadline through full response-body consumption. */
final class CurrentPermissionSnapshotTransport implements HttpRbac3AuthorizationClient.Transport {
    private final HttpClient client;

    CurrentPermissionSnapshotTransport() {
        this(defaultTls());
    }

    CurrentPermissionSnapshotTransport(SSLContext tls) {
        var jsse = new JdkSslContext(tls, true, ClientAuth.NONE);
        client = HttpClient.create().noProxy().disableRetry(true).followRedirect(false)
                .secure(spec -> spec.sslContext(jsse));
    }

    @Override
    public HttpRbac3AuthorizationClient.HttpResponse get(URI uri, String serviceToken, String userToken, Duration remaining)
            throws IOException, InterruptedException {
        // Managed bindings map canonical HTTPS identity to exact internal HTTP sockets.
        var transport = switch (uri.getScheme()) {
            case "http" -> client.noSSL();
            case "https" -> client;
            default -> throw new IOException("CURRENT_PERMISSION_SNAPSHOT_SCHEME_INVALID");
        };
        var request = HttpRbac3AuthorizationClient.request(uri, serviceToken, userToken, remaining);
        try {
            var response = transport.headers(headers -> request.headers().map()
                            .forEach((name, values) -> headers.set(name, values)))
                    .get().uri(uri)
                    .responseSingle((head, body) -> body.asString(StandardCharsets.UTF_8).defaultIfEmpty("")
                            .map(value -> new HttpRbac3AuthorizationClient.HttpResponse(head.status().code(), value)))
                    .block(remaining);
            if (response == null) throw new IOException("CURRENT_PERMISSION_SNAPSHOT_RESPONSE_MISSING");
            return response;
        } catch (RuntimeException unavailable) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException("CURRENT_PERMISSION_SNAPSHOT_INTERRUPTED");
            throw new IOException("CURRENT_PERMISSION_SNAPSHOT_TRANSPORT_UNAVAILABLE");
        }
    }

    private static SSLContext defaultTls() {
        try { return SSLContext.getDefault(); }
        catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("CURRENT_PERMISSION_JSSE_UNAVAILABLE");
        }
    }
}

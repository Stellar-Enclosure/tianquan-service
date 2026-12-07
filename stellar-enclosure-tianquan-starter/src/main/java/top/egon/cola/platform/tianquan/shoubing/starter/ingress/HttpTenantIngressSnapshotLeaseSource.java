package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import java.io.IOException;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.springframework.http.MediaType;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceOAuth2Client;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceTokenRequest;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseRequestDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseResponseDTO;

/** Fixed control-plane route using the receiver's existing SERVICE OAuth registration. */
public final class HttpTenantIngressSnapshotLeaseSource implements TenantIngressSnapshotLeaseSource, AutoCloseable {
    public static final String SCOPE = "service:tenant-ingress:snapshot";
    public static final String PATH = "/internal/v1/tenant-ingress/snapshot-leases:resolve";
    private static final String PVE_TEST_FEED = "http://tianshu-admin-http-stable.stellar-platform-test.svc.cluster.local:18080" + PATH;
    private static final int MAX_RESPONSE = 32 * 1024 * 1024;
    private final URI endpoint;
    private final String credentialIssuer;
    private final IdpServiceTokenRequest credential;
    private final IdpServiceOAuth2Client oauth;
    private final ObjectMapper mapper;
    private final ObjectReader reader;
    private final HttpClient client;

    public HttpTenantIngressSnapshotLeaseSource(TenantIngressProperties properties, String appId,
            IdpServiceOAuth2Client oauth, ObjectMapper mapper) {
        this.endpoint = endpoint(properties.getFeedUrl());
        URI issuer = TenantIngressMaterialCodec.https(properties.getFeedCredentialIssuer().toASCIIString());
        if (TenantIngressFormats.humanIssuer(issuer)) {
            throw new IllegalArgumentException("Tenant ingress requires a legacy SERVICE issuer");
        }
        this.credentialIssuer = issuer.toASCIIString();
        String controlTenant = properties.getFeedControlTenantId();
        TenantIngressFormats.positiveLong(controlTenant);
        this.credential = new IdpServiceTokenRequest(properties.getFeedRegistrationId(), appId,
                properties.getFeedAudience(), ServiceTokenContext.TENANT, controlTenant, Set.of(SCOPE));
        this.oauth = oauth;
        this.mapper = mapper;
        this.reader = mapper.readerFor(TenantIngressSnapshotLeaseResponseDTO.class)
                .with(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, DeserializationFeature.FAIL_ON_TRAILING_TOKENS,
                        DeserializationFeature.FAIL_ON_NUMBERS_FOR_ENUMS)
                .with(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
        if (!credentialIssuer.equals(oauth.authorizationKey(credential).issuer())) {
            throw new IllegalArgumentException("Tenant ingress SERVICE issuer does not match registration");
        }
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2))
                .followRedirects(HttpClient.Redirect.NEVER).proxy(ProxySelector.of(null)).build();
    }

    @Override
    public TenantIngressSnapshotLeaseResponseDTO resolve(TenantIngressSnapshotLeaseRequestDTO request) {
        long started = System.nanoTime();
        try {
            byte[] payload = mapper.writeValueAsBytes(request);
            String token = oauth.authorizeBounded(credential, credentialIssuer, remaining(started)).getTokenValue();
            HttpRequest.Builder outbound = HttpRequest.newBuilder(endpoint).timeout(remaining(started))
                    .header("Content-Type", MediaType.APPLICATION_JSON_VALUE)
                    .header("Accept", MediaType.APPLICATION_JSON_VALUE)
                    .header("Authorization", "Bearer " + token)
                    .POST(HttpRequest.BodyPublishers.ofByteArray(payload));
            if ("http".equals(endpoint.getScheme())) {
                outbound.version(HttpClient.Version.HTTP_1_1);
            }
            var response = readResponse(client, outbound.build(), remaining(started));
            if (response.statusCode() == 401) {
                oauth.invalidateBounded(credential, credentialIssuer, remaining(started));
            }
            var types = response.headers().allValues("Content-Type");
            if (response.statusCode() != 200 || types.size() != 1
                    || !MediaType.APPLICATION_JSON.isCompatibleWith(MediaType.parseMediaType(types.getFirst()))) {
                throw unavailable();
            }
            JsonNode envelope = reader.readTree(response.body());
            requireWireTypes(envelope);
            var batch = (TenantIngressSnapshotLeaseResponseDTO) reader.readValue(envelope.traverse(mapper));
            remaining(started);
            return batch;
        } catch (IOException failed) {
            throw unavailable();
        }
    }

    static HttpResponse<byte[]> readResponse(HttpClient client, HttpRequest request, Duration timeout) {
        var pending = client.sendAsync(request, info -> HttpResponse.BodySubscribers.limiting(
                HttpResponse.BodySubscribers.ofByteArray(), MAX_RESPONSE));
        try {
            return pending.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
        } catch (InterruptedException interrupted) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw unavailable();
        } catch (TimeoutException expired) {
            pending.cancel(true);
            throw unavailable();
        } catch (ExecutionException failed) {
            throw unavailable();
        }
    }

    private static void requireWireTypes(JsonNode envelope) {
        if (envelope == null || !utcInstant(envelope.get("issuedAt")) || !utcInstant(envelope.get("expiresAt"))) {
            throw unavailable();
        }
        JsonNode entries = envelope.path("entries");
        if (!entries.isArray() || entries.size() > 1000) {
            throw unavailable();
        }
        for (JsonNode entry : entries) {
            if (!entry.path("host").isTextual() || !entry.path("revision").isTextual()
                    || !entry.path("digest").isTextual() || !entry.path("fence").isTextual()
                    || !entry.path("state").isTextual()) {
                throw unavailable();
            }
        }
    }

    private static boolean utcInstant(JsonNode node) {
        return node != null && node.isTextual() && node.textValue().endsWith("Z");
    }

    @Override
    public void close() {
        client.shutdownNow();
    }

    private static Duration remaining(long started) {
        long nanos = TenantIngressSnapshotPoller.BUDGET.toNanos() - (System.nanoTime() - started);
        if (nanos <= 0) {
            throw unavailable();
        }
        return Duration.ofNanos(nanos);
    }

    static URI endpoint(URI candidate) {
        if (candidate == null || candidate.getHost() == null || candidate.getRawUserInfo() != null
                || candidate.getRawQuery() != null || candidate.getRawFragment() != null
                || !PATH.equals(candidate.getRawPath()) || candidate.getPort() == 0 || candidate.getPort() > 65535
                || !("https".equals(candidate.getScheme()) || PVE_TEST_FEED.equals(candidate.toASCIIString()))) {
            throw new IllegalArgumentException("Invalid tenant ingress feed endpoint");
        }
        return candidate;
    }

    private static IllegalStateException unavailable() {
        return new IllegalStateException("Tenant ingress snapshot feed unavailable");
    }
}

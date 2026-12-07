package top.egon.cola.platform.tianquan.jianshen.starter.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedUserTokenCarrier;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpTransportBindingRegistry;

/**
 * Fetches USER authorization snapshots with two explicit credentials.
 */
@Slf4j
public final class HttpRbac3AuthorizationClient implements Rbac3AuthorizationClient, AutoCloseable {
    private static final String SNAPSHOTS_PATH = "/internal/v1/authorization/snapshots/current";
    private static final String POLICIES_PATH = "/internal/v1/authorization/policies/current";
    private final URI endpoint;
    private final String expectedSystemCode;
    private final IdpTransportBindingRegistry bindings;
    private final HttpTenantServiceTokenSupplier serviceTokens;
    private final Duration timeout;
    private final ObjectMapper objectMapper;
    private final Transport transport;
    private final Duration currentPermissionTimeout;
    private final Transport currentPermissionTransport;
    private final ThreadPoolExecutor currentPermissionPreparation;

    public HttpRbac3AuthorizationClient(URI endpoint,
                                        HttpTenantServiceTokenSupplier serviceTokens,
                                        Duration timeout,
                                        ObjectMapper objectMapper) {
        this(endpoint, serviceTokens, timeout, objectMapper, new JdkTransport(timeout));
    }

    HttpRbac3AuthorizationClient(URI endpoint,
                                 HttpTenantServiceTokenSupplier serviceTokens,
                                 Duration timeout,
                                 ObjectMapper objectMapper,
                                 Transport transport) {
        this(endpoint, serviceTokens, timeout, objectMapper, null, null, transport);
    }

    /** Native deployments retain canonical HTTPS identity while requiring two exact internal GET routes. */
    public HttpRbac3AuthorizationClient(URI endpoint, HttpTenantServiceTokenSupplier serviceTokens,
            Duration timeout, ObjectMapper objectMapper, String expectedSystemCode,
            IdpTransportBindingRegistry bindings) {
        this(endpoint, serviceTokens, timeout, objectMapper, expectedSystemCode, bindings, (Duration) null);
    }

    public HttpRbac3AuthorizationClient(URI endpoint, HttpTenantServiceTokenSupplier serviceTokens,
            Duration timeout, ObjectMapper objectMapper, String expectedSystemCode,
            IdpTransportBindingRegistry bindings, Duration currentPermissionTimeout) {
        this(endpoint, serviceTokens, timeout, objectMapper, Objects.requireNonNull(expectedSystemCode, "expectedSystemCode"),
                Objects.requireNonNull(bindings, "bindings"), new JdkTransport(timeout), currentPermissionTimeout,
                currentPermissionTimeout == null ? null : new CurrentPermissionSnapshotTransport());
    }

    HttpRbac3AuthorizationClient(URI endpoint, HttpTenantServiceTokenSupplier serviceTokens,
            Duration timeout, ObjectMapper objectMapper, String expectedSystemCode,
            IdpTransportBindingRegistry bindings, Transport transport) {
        this(endpoint, serviceTokens, timeout, objectMapper, expectedSystemCode, bindings, transport, null, null);
    }

    HttpRbac3AuthorizationClient(URI endpoint, HttpTenantServiceTokenSupplier serviceTokens,
            Duration timeout, ObjectMapper objectMapper, String expectedSystemCode,
            IdpTransportBindingRegistry bindings, Transport transport, Duration currentPermissionTimeout,
            Transport currentPermissionTransport) {
        this.endpoint = secureEndpoint(endpoint);
        this.serviceTokens = Objects.requireNonNull(serviceTokens, "serviceTokens");
        this.timeout = bounded(timeout);
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.transport = Objects.requireNonNull(transport, "transport");
        this.expectedSystemCode = expectedSystemCode;
        this.bindings = bindings;
        this.currentPermissionTimeout = currentPermissionTimeout;
        this.currentPermissionTransport = currentPermissionTransport;
        if (currentPermissionTimeout != null && (!"tianshu".equals(expectedSystemCode) || bindings == null
                || currentPermissionTimeout.isNegative() || currentPermissionTimeout.isZero()
                || currentPermissionTimeout.compareTo(Duration.ofSeconds(12)) > 0 || currentPermissionTransport == null)) {
            throw new IllegalArgumentException("CURRENT_PERMISSION_READ_REQUIRES_TIANSHU_MANAGED_TRANSPORT");
        }
        if (expectedSystemCode != null || bindings != null) {
            if (expectedSystemCode == null || expectedSystemCode.isBlank() || expectedSystemCode.length() > 128
                    || expectedSystemCode.codePoints().anyMatch(Character::isISOControl) || bindings == null
                    || !"https".equals(endpoint.getScheme()) || endpoint.getHost() == null
                    || endpoint.getRawUserInfo() != null || endpoint.getRawQuery() != null || endpoint.getRawFragment() != null
                    || !endpoint.normalize().equals(endpoint)) throw new IllegalArgumentException("TIANQUAN_JIANSHEN_MANAGED_TRANSPORT_INVALID");
            serviceTokens.requireManagedTransport(endpoint.resolve(SNAPSHOTS_PATH), endpoint.resolve(POLICIES_PATH), bindings);
        }
        currentPermissionPreparation = currentPermissionTimeout == null ? null : new ThreadPoolExecutor(
                0, 4, 30, TimeUnit.SECONDS, new SynchronousQueue<>(),
                Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false)
                        .name("current-permission-binding-", 1).factory());
    }

    @Override
    public SystemAuthorizationSnapshot fetch(String systemCode, IdentityPrincipal principal)
            throws InterruptedException {
        Objects.requireNonNull(principal, "principal");
        return fetch(systemCode, principal, VerifiedUserTokenCarrier.current());
    }

    @Override
    public SystemAuthorizationSnapshot fetch(
            String systemCode,
            IdentityPrincipal principal,
            String userAccessToken) throws InterruptedException {
        return fetchSnapshot(systemCode, principal, userAccessToken, Read.SNAPSHOT);
    }

    @Override
    public SystemAuthorizationSnapshot fetchFresh(String systemCode, IdentityPrincipal principal,
            String userAccessToken) throws InterruptedException {
        return fetchSnapshot(systemCode, principal, userAccessToken, Read.FRESH_SNAPSHOT);
    }

    private SystemAuthorizationSnapshot fetchSnapshot(String systemCode, IdentityPrincipal principal,
            String userAccessToken, Read read) throws InterruptedException {
        Objects.requireNonNull(principal, "principal");
        String userToken = requiredUserToken(userAccessToken);
        try {
            HttpResponse response = get(systemCode, principal.tenantId(), userToken, read);
            return decodeUserSnapshot(response);
        } catch (AuthorizationDeniedException | AuthorizationUnavailableException exception) {
            throw exception;
        } catch (IOException | RuntimeException exception) {
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE", bindings == null ? exception : null);
        }
    }

    @Override
    public SystemAuthorizationSnapshot fetchCurrentPermission(String systemCode, IdentityPrincipal principal,
            String userAccessToken, Duration budget) throws InterruptedException {
        Objects.requireNonNull(principal, "principal");
        String userToken = requiredUserToken(userAccessToken);
        if (currentPermissionTimeout == null || !expectedSystemCode.equals(systemCode)
                || budget == null || budget.isZero() || budget.isNegative()) {
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
        }
        Duration limit = budget.compareTo(currentPermissionTimeout) <= 0 ? budget : currentPermissionTimeout;
        long started = System.nanoTime();
        String stage = "managed_binding";
        int status = 0;
        try {
            var bound = prepareCurrentPermission(principal.tenantId(), started, limit);
            stage = "service_token";
            String token = serviceTokens.authorizeManaged(bound, remaining(started, limit));
            log.debug("Current permission stage={} elapsedMs={}", stage, elapsedMillis(started));
            stage = "snapshot_body";
            URI uri = URI.create(bound.snapshots().toASCIIString() + "?systemCode=" + encode(expectedSystemCode));
            var response = currentPermissionTransport.get(uri, token, userToken, remaining(started, limit));
            status = response.statusCode();
            log.debug("Current permission stage={} elapsedMs={} status={}", stage, elapsedMillis(started), status);
            stage = "snapshot_decode";
            var snapshot = decodeUserSnapshot(response);
            remaining(started, limit);
            return snapshot;
        } catch (InterruptedException interrupted) {
            log.warn("Current permission stage={} elapsedMs={} budgetMs={} status={} outcome=interrupted",
                    stage, elapsedMillis(started), limit.toMillis(), status);
            throw interrupted;
        } catch (AuthorizationDeniedException | AuthorizationUnavailableException known) {
            log.warn("Current permission stage={} elapsedMs={} budgetMs={} status={} outcome={}",
                    stage, elapsedMillis(started), limit.toMillis(), status,
                    known instanceof AuthorizationDeniedException ? "denied" : "unavailable");
            throw known;
        } catch (IOException | RuntimeException failed) {
            log.warn("Current permission stage={} elapsedMs={} budgetMs={} status={} outcome=transport_or_payload_failure",
                    stage, elapsedMillis(started), limit.toMillis(), status);
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
        }
    }

    private HttpTenantServiceTokenSupplier.ManagedAuthorization prepareCurrentPermission(String tenantId,
            long started, Duration limit) throws InterruptedException {
        // Registration projection locks may block. Only the explicit tenant reaches this worker.
        remaining(started, limit);
        var task = currentPermissionPreparation.submit(() -> serviceTokens.prepareManaged(tenantId,
                endpoint.resolve(SNAPSHOTS_PATH), endpoint.resolve(POLICIES_PATH), bindings));
        try {
            return task.get(remaining(started, limit).toNanos(), TimeUnit.NANOSECONDS);
        } catch (TimeoutException | ExecutionException unavailable) {
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
        } finally {
            task.cancel(true);
        }
    }

    @Override
    public void close() {
        if (currentPermissionPreparation != null) currentPermissionPreparation.shutdownNow();
    }

    private SystemAuthorizationSnapshot decodeUserSnapshot(HttpResponse response) throws IOException {
        if (response.statusCode() == 401 || response.statusCode() == 403 || response.statusCode() == 404) {
            throw new AuthorizationDeniedException("TIANQUAN_JIANSHEN_AUTHORIZATION_DENIED");
        }
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
        }
        JsonNode data = objectMapper.readTree(response.body()).get("data");
        if (data == null || data.isNull()) {
            throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_RESPONSE_INVALID");
        }
        return objectMapper.treeToValue(data, SystemAuthorizationSnapshot.class);
    }

    @Override
    public top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot fetchPolicy(String systemCode,
            top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal caller) throws InterruptedException {
        if (caller == null || caller.tenantId() == null) throw new AuthorizationDeniedException("SERVICE_IDENTITY_DENIED");
        try {
            HttpResponse response = get(systemCode, caller.tenantId(), null, Read.POLICY);
            if (response.statusCode() == 401 || response.statusCode() == 403) throw new AuthorizationDeniedException("SERVICE_POLICY_DENIED");
            if (response.statusCode() != 200) throw new AuthorizationUnavailableException("SERVICE_POLICY_RUNTIME_UNAVAILABLE");
            JsonNode data = objectMapper.readTree(response.body()).get("data");
            if (data == null || data.isNull()) throw new AuthorizationUnavailableException("SERVICE_POLICY_RESPONSE_INVALID");
            var policy = objectMapper.treeToValue(data, top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot.class);
            if (!caller.tenantId().equals(policy.catalogScope().tenantId()) || !systemCode.equals(policy.catalogScope().applicationCode())) {
                throw new AuthorizationDeniedException("SERVICE_POLICY_BINDING_MISMATCH");
            }
            return policy;
        } catch (AuthorizationDeniedException | AuthorizationUnavailableException known) { throw known; }
        catch (IOException | RuntimeException failed) { throw new AuthorizationUnavailableException("SERVICE_POLICY_RUNTIME_UNAVAILABLE", bindings == null ? failed : null); }
    }

    @Override
    public SystemAuthorizationSnapshot fetchDelegated(String systemCode, String verifiedServiceTenant, String userAccessToken)
            throws InterruptedException {
        if (verifiedServiceTenant == null || !verifiedServiceTenant.matches("[1-9][0-9]{0,18}")) {
            throw new AuthorizationDeniedException("DELEGATED_TENANT_INVALID");
        }
        try { Long.parseLong(verifiedServiceTenant); }
        catch (NumberFormatException invalid) { throw new AuthorizationDeniedException("DELEGATED_TENANT_INVALID"); }
        String userToken = requiredUserToken(userAccessToken);
        try {
            HttpResponse response = get(systemCode, verifiedServiceTenant, userToken, Read.SNAPSHOT);
            if (response.statusCode() == 401 || response.statusCode() == 403 || response.statusCode() == 404) {
                throw new AuthorizationDeniedException("TIANQUAN_JIANSHEN_AUTHORIZATION_DENIED");
            }
            if (response.statusCode() != 200) throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
            JsonNode data = objectMapper.readTree(response.body()).get("data");
            if (data == null || data.isNull()) throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_RESPONSE_INVALID");
            var snapshot = objectMapper.treeToValue(data, SystemAuthorizationSnapshot.class);
            var view = snapshot.permissionSnapshot();
            if (view == null || snapshot.policyBinding() == null || !systemCode.equals(snapshot.systemCode())
                    || !verifiedServiceTenant.equals(snapshot.tenantId()) || !view.catalogScope().tenantId().equals(verifiedServiceTenant)
                    || !view.catalogScope().applicationCode().equals(systemCode) || !view.subject().equals(snapshot.identitySub())
                    || !snapshot.expiresAt().isAfter(java.time.Instant.now())) {
                throw new AuthorizationDeniedException("DELEGATED_USER_VIEW_BINDING_MISMATCH");
            }
            return snapshot;
        } catch (AuthorizationDeniedException | AuthorizationUnavailableException known) { throw known; }
        catch (IOException | RuntimeException failed) { throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE", bindings == null ? failed : null); }
    }

    private enum Read { SNAPSHOT, FRESH_SNAPSHOT, POLICY }

    private HttpResponse get(String systemCode, String tenantId, String userToken, Read read)
            throws IOException, InterruptedException {
        if (bindings == null) {
            URI target = endpoint.resolve((read == Read.POLICY ? POLICIES_PATH : SNAPSHOTS_PATH) + snapshotQuery(systemCode, read));
            return transport.get(target, serviceTokens.apply(tenantId), userToken, timeout);
        }
        if (!expectedSystemCode.equals(systemCode)) {
            throw new AuthorizationDeniedException("TIANQUAN_JIANSHEN_AUTHORIZATION_BINDING_MISMATCH");
        }
        long started = System.nanoTime();
        var bound = serviceTokens.prepareManaged(tenantId, endpoint.resolve(SNAPSHOTS_PATH), endpoint.resolve(POLICIES_PATH), bindings);
        String serviceToken = serviceTokens.authorizeManaged(bound, remaining(started));
        URI fixed = read == Read.POLICY ? bound.policies() : bound.snapshots();
        URI target = URI.create(fixed.toASCIIString() + snapshotQuery(expectedSystemCode, read));
        return transport.get(target, serviceToken, userToken, remaining(started));
    }

    private static String snapshotQuery(String systemCode, Read read) {
        return "?systemCode=" + encode(systemCode) + (read == Read.FRESH_SNAPSHOT ? "&fresh=true" : "");
    }

    private Duration remaining(long started) {
        return remaining(started, timeout);
    }

    private static Duration remaining(long started, Duration budget) {
        long left = budget.toNanos() - (System.nanoTime() - started);
        if (left <= 0) throw new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
        return Duration.ofNanos(left);
    }

    private static long elapsedMillis(long started) {
        return Duration.ofNanos(System.nanoTime() - started).toMillis();
    }

    private static String requiredUserToken(String value) {
        if (value == null || value.isBlank() || value.length() > 16_384) {
            throw new AuthorizationUnavailableException(
                    "TIANQUAN_JIANSHEN_USER_TOKEN_UNAVAILABLE"
            );
        }
        return value.trim();
    }

    private static URI secureEndpoint(URI value) {
        Objects.requireNonNull(value, "endpoint");
        boolean loopback = "localhost".equalsIgnoreCase(value.getHost())
                || "127.0.0.1".equals(value.getHost()) || "::1".equals(value.getHost());
        if (!"https".equalsIgnoreCase(value.getScheme())
                && !("http".equalsIgnoreCase(value.getScheme()) && loopback)) {
            throw new IllegalArgumentException("Tianquan-Jianshen authorization endpoint must use HTTPS or loopback HTTP");
        }
        return value;
    }

    private static Duration bounded(Duration value) {
        Objects.requireNonNull(value, "timeout");
        if (value.compareTo(Duration.ofMillis(100)) < 0 || value.compareTo(Duration.ofSeconds(5)) > 0) {
            throw new IllegalArgumentException("timeout is outside the safe range");
        }
        return value;
    }

    private static String encode(String value) {
        if (value == null || value.isBlank()) throw new IllegalArgumentException("systemCode is required");
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    @FunctionalInterface
    interface Transport {
        HttpResponse get(URI uri, String serviceToken, String userToken, Duration timeout)
                throws IOException, InterruptedException;
    }

    record HttpResponse(int statusCode, String body) {
    }

    static HttpRequest request(URI uri, String serviceToken, String userToken, Duration timeout) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).timeout(timeout)
                .header("Accept", "application/json").header("Authorization", "Bearer " + serviceToken);
        if ("http".equalsIgnoreCase(uri.getScheme())) {
            builder.version(HttpClient.Version.HTTP_1_1);
        }
        if (userToken != null) builder.header("X-Egon-Subject-Token", userToken);
        var trace = top.egon.cola.component.common.trace.TraceContext.capture();
        if (trace.traceId() != null) trace.child().inject(builder::header);
        return builder.GET().build();
    }

    private static final class JdkTransport implements Transport {
        private final HttpClient client;

        private JdkTransport(Duration timeout) {
            client = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).connectTimeout(timeout)
                    .followRedirects(HttpClient.Redirect.NEVER).build();
        }

        @Override
        public HttpResponse get(URI uri, String serviceToken, String userToken, Duration timeout)
                throws IOException, InterruptedException {
            var response = client.send(request(uri, serviceToken, userToken, timeout), BodyHandlers.ofString());
            return new HttpResponse(response.statusCode(), response.body());
        }
    }
}

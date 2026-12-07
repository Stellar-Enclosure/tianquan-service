package top.egon.cola.platform.tianquan.jianshen.starter.permission;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient.AuthorizationDeniedException;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient.AuthorizationUnavailableException;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpAuthenticationToken;
import top.egon.cola.platform.tianquan.shoubing.starter.security.domain.TokenAuditProofBO;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/** Synchronous SERVICE output is held until the exact current API and FIELD policy is confirmed again. */
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public final class PermissionServiceOutputProjection {
    private static final ThreadLocal<OutputScope> ACTIVE = new ThreadLocal<>();
    private static final int MAX_BODY_BYTES = 8 * 1024 * 1024;

    @Qualifier("permissionExecutionGuard")
    private final PermissionExecutionGuard execution;

    @FunctionalInterface
    public interface BodyWriter<E extends Exception> {
        void write(OutputStream output) throws E;
    }

    /**
     * Runs the normal authorized API and serialization inside one bounded output operation.
     * The callback writes only to the supplied sink. Its bytes are returned only after the final policy check.
     */
    public <E extends Exception> byte[] project(String apiKey, BodyWriter<E> writer) throws E {
        Objects.requireNonNull(writer, "writer");
        var active = ACTIVE.get();
        if (active != null) {
            throw active.execution.deniedServiceOutput(active.reject("SERVICE_OUTPUT_NESTED").getMessage());
        }
        execution.resource(apiKey, ResourceType.API);
        var body = new BoundedBody();
        try {
            var scope = new OutputScope(execution, apiKey);
            ACTIVE.set(scope);
            writer.write(body);
            body.seal();
            scope.verifyCurrentPolicy();
            return body.release();
        } catch (AuthorizationDeniedException denied) {
            throw execution.deniedServiceOutput(denied.getMessage());
        } finally {
            body.discard();
            ACTIVE.remove();
        }
    }

    static void recordApiCheck(PermissionExecutionGuard execution, PermissionServicePolicyGuard policies,
            String apiKey, ServiceIdentityPrincipal caller, ServicePolicySnapshot policy) {
        var scope = ACTIVE.get();
        if (scope == null) return;
        scope.verifyIdentity();
        if (scope.execution != execution || scope.principal != caller || !scope.apiKey.equals(apiKey)
                || policy == null || (scope.policies != null && scope.policies != policies)) {
            throw scope.reject("SERVICE_OUTPUT_API_BINDING_MISMATCH");
        }
        if (scope.initialPolicy == null) {
            scope.policies = policies;
            scope.initialPolicy = policy;
        } else {
            scope.verifySamePolicy(policy);
        }
    }

    static ServicePolicySnapshot policyForField(PermissionServicePolicyGuard policies, PermissionPolicyRegistry registry,
            ServiceIdentityPrincipal caller, String apiKey, String fieldKey) {
        var scope = ACTIVE.get();
        if (scope == null) return null;
        scope.verifyIdentity();
        if (scope.policies != policies || !policies.owns(registry)
                || scope.principal != caller || !scope.apiKey.equals(apiKey)) {
            throw scope.reject("SERVICE_OUTPUT_FIELD_BINDING_MISMATCH");
        }
        scope.checkedFields.add(fieldKey);
        return scope.initialPolicy;
    }

    /** Called by the transport field writer before it selects an authorization branch. */
    public static void verifyFieldContext() {
        var scope = ACTIVE.get();
        if (scope == null) return;
        try {
            scope.verifyIdentity();
            if (!scope.apiKey.equals(PermissionExecutionContext.currentApiKeyOrNull())) {
                throw scope.reject("SERVICE_OUTPUT_API_BINDING_MISMATCH");
            }
        } catch (AuthorizationDeniedException denied) {
            throw scope.execution.deniedServiceOutput(denied.getMessage());
        }
    }

    /** A caught serializer or guard failure cannot release the remaining buffered fields. */
    public static void rejectActiveOutput() {
        var scope = ACTIVE.get();
        if (scope != null) scope.rejected = true;
    }

    private static final class OutputScope {
        private final PermissionExecutionGuard execution;
        private final String apiKey;
        private final SecurityContext securityContext;
        private final IdpAuthenticationToken authentication;
        private final ServiceIdentityPrincipal principal;
        private final TokenAuditProofBO proof;
        private final Set<String> checkedFields = new LinkedHashSet<>();
        private PermissionServicePolicyGuard policies;
        private ServicePolicySnapshot initialPolicy;
        private boolean rejected;

        private OutputScope(PermissionExecutionGuard execution, String apiKey) {
            this.execution = execution;
            this.apiKey = apiKey;
            securityContext = SecurityContextHolder.getContext();
            if (!(securityContext.getAuthentication() instanceof IdpAuthenticationToken token)
                    || !(token.getPrincipal() instanceof ServiceIdentityPrincipal service)
                    || !(token.getDetails() instanceof TokenAuditProofBO verifiedProof)
                    || !PermissionExecutionContext.verifiedService(service)
                    || !verifiedProof.issuer().equals(token.verifiedIssuer())
                    || !verifiedProof.resource().equals(service.resourceUri())) {
                throw reject("SERVICE_OUTPUT_IDENTITY_DENIED");
            }
            authentication = token;
            principal = service;
            proof = verifiedProof;
        }

        private void verifyIdentity() {
            if (rejected || SecurityContextHolder.getContext() != securityContext
                    || securityContext.getAuthentication() != authentication || authentication.getDetails() != proof
                    || !PermissionExecutionContext.verifiedService(principal)) {
                throw reject("SERVICE_OUTPUT_IDENTITY_DENIED");
            }
        }

        private void verifyCurrentPolicy() {
            verifyIdentity();
            if (initialPolicy == null) throw reject("SERVICE_OUTPUT_API_CHECK_REQUIRED");
            var current = execution.freshServiceApiPolicy(apiKey, principal);
            verifyIdentity();
            verifySamePolicy(current);
            for (String key : checkedFields) {
                policies.requireLocal(principal, current, key);
            }
            policies.requireLocal(principal, initialPolicy, apiKey);
            policies.requireLocal(principal, current, apiKey);
        }

        private void verifySamePolicy(ServicePolicySnapshot current) {
            if (current == null || !initialPolicy.catalogScope().equals(current.catalogScope())
                    || !initialPolicy.catalogVersion().equals(current.catalogVersion())
                    || !initialPolicy.policyVersion().equals(current.policyVersion())
                    || !initialPolicy.policyBinding().equals(current.policyBinding())
                    || !initialPolicy.resourceKeys().equals(current.resourceKeys())) {
                throw reject("FIELD_AUTHORIZATION_VIEW_CHANGED");
            }
        }

        private AuthorizationDeniedException reject(String reason) {
            rejected = true;
            return new AuthorizationDeniedException(reason);
        }
    }

    private static final class BoundedBody extends OutputStream {
        private static final byte[] EMPTY = new byte[0];
        private final Thread owner = Thread.currentThread();
        private byte[] bytes = EMPTY;
        private int size;
        private boolean closed;
        private boolean rejected;

        @Override
        public synchronized void write(int value) throws IOException {
            reserve(1);
            bytes[size++] = (byte) value;
        }

        @Override
        public synchronized void write(byte[] source, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, source.length);
            reserve(length);
            System.arraycopy(source, offset, bytes, size, length);
            size += length;
        }

        private void reserve(int length) throws IOException {
            requireOwner();
            if (closed || rejected || length > MAX_BODY_BYTES - size) {
                rejected = true;
                throw new IOException("SERVICE_OUTPUT_BUFFER_REJECTED");
            }
            if (length > bytes.length - size) {
                int capacity = Math.max(size + length, Math.max(4096, bytes.length * 2));
                bytes = Arrays.copyOf(bytes, Math.min(MAX_BODY_BYTES, capacity));
            }
        }

        private void requireOwner() throws IOException {
            if (Thread.currentThread() != owner) {
                rejected = true;
                throw new IOException("SERVICE_OUTPUT_THREAD_MISMATCH");
            }
        }

        @Override
        public synchronized void close() throws IOException {
            requireOwner();
            closed = true;
        }

        private synchronized void seal() {
            closed = true;
            requireAccepted();
            if (size != bytes.length) {
                bytes = Arrays.copyOf(bytes, size);
            }
        }

        private synchronized byte[] release() {
            // A retained sink can still be rejected by a writer while policy verification is in flight.
            requireAccepted();
            byte[] output = bytes;
            discard();
            return output;
        }

        private void requireAccepted() {
            if (rejected) throw new AuthorizationUnavailableException("SERVICE_OUTPUT_BUFFER_REJECTED");
        }

        private synchronized void discard() {
            closed = true;
            bytes = EMPTY;
            size = 0;
        }
    }
}

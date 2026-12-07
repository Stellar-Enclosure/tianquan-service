package top.egon.cola.platform.tianquan.jianshen.starter.permission;

import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient;
import top.egon.cola.platform.tianquan.jianshen.starter.cache.ShortTtlSingleFlightCache;
import java.time.Clock;
import java.time.Duration;
import java.net.URI;

/** The executing host uses its fixed SERVICE credential to inspect current policy; no USER is synthesized. */
public final class PermissionServicePolicyGuard {
    private final PermissionPolicyRegistry registry;
    private final Rbac3AuthorizationClient client;
    private final String systemCode;
    private final java.time.Clock clock;
    private final ShortTtlSingleFlightCache<Key, ServicePolicySnapshot> cache;

    public PermissionServicePolicyGuard(PermissionPolicyRegistry registry, Rbac3AuthorizationClient client, String systemCode) {
        this(registry, client, systemCode, java.time.Clock.systemUTC());
    }

    public PermissionServicePolicyGuard(PermissionPolicyRegistry registry, Rbac3AuthorizationClient client, String systemCode, java.time.Clock clock) {
        this(registry, client, systemCode, clock, Duration.ZERO, 5000);
    }

    public PermissionServicePolicyGuard(PermissionPolicyRegistry registry, Rbac3AuthorizationClient client, String systemCode,
            Clock clock, Duration cacheTtl, int maxSize) {
        this.registry = registry; this.client = client; this.systemCode = systemCode; this.clock = clock;
        this.cache = new ShortTtlSingleFlightCache<>(clock, cacheTtl, maxSize, ServicePolicySnapshot::expiresAt);
    }

    public ServicePolicySnapshot require(ServiceIdentityPrincipal principal, String resourceKey) {
        requireIdentity(principal);
        try {
            ServicePolicySnapshot policy = cache.get(new Key(systemCode, principal, verifiedIssuer(), resourceKey), principal.expiresAt(),
                    () -> fetch(principal, resourceKey));
            requireLocal(principal, policy, resourceKey);
            return policy;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Rbac3AuthorizationClient.AuthorizationUnavailableException("SERVICE_POLICY_RUNTIME_UNAVAILABLE", interrupted);
        }
    }

    private ServicePolicySnapshot fetch(ServiceIdentityPrincipal principal, String resourceKey) {
        try {
            var policy = client.fetchPolicy(systemCode, principal);
            requireBinding(principal, policy, resourceKey);
            return policy;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new Rbac3AuthorizationClient.AuthorizationUnavailableException("SERVICE_POLICY_RUNTIME_UNAVAILABLE", interrupted);
        }
    }

    /** The final buffered-output fence confirms policy directly with the authority. */
    ServicePolicySnapshot requireFresh(ServiceIdentityPrincipal principal, String resourceKey) {
        requireIdentity(principal);
        return fetch(principal, resourceKey);
    }

    private URI verifiedIssuer() {
        var authentication = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        if (authentication instanceof top.egon.cola.platform.tianquan.shoubing.starter.security.IdpAuthenticationToken token) {
            try { return token.verifiedIssuer(); }
            catch (IllegalStateException missing) {
                if (!"VERIFIED_ISSUER_UNAVAILABLE".equals(missing.getMessage())) throw missing;
            }
        }
        return top.egon.cola.platform.tianquan.shoubing.starter.security.rpc.IdpRpcSecurityContext.currentProofOrNull().issuer();
    }

    private record Key(String systemCode, ServiceIdentityPrincipal principal, URI issuer, String resourceKey) { }

    /** FIELD output can reuse a validated view only while its complete response is held by the projection. */
    public void requireOutputField(ServiceIdentityPrincipal principal, String apiKey,
            PermissionPolicyRegistry fieldRegistry, String fieldKey) {
        var policy = PermissionServiceOutputProjection.policyForField(this, fieldRegistry, principal, apiKey, fieldKey);
        if (policy == null) {
            policy = require(principal, apiKey);
        } else {
            requireLocal(principal, policy, apiKey);
        }
        fieldRegistry.requireActive(policy, fieldKey);
    }

    boolean owns(PermissionPolicyRegistry candidate) {
        return registry == candidate;
    }

    /** Revalidates the current identity, expiry and deployment binding of a request-memoized policy. */
    public void requireLocal(ServiceIdentityPrincipal principal, ServicePolicySnapshot policy, String resourceKey) {
        requireIdentity(principal);
        requireBinding(principal, policy, resourceKey);
    }

    private void requireIdentity(ServiceIdentityPrincipal principal) {
        if (principal == null || principal.tenantId() == null || !principal.expiresAt().isAfter(clock.instant())
                || !PermissionExecutionContext.verifiedService(principal)) {
            throw new Rbac3AuthorizationClient.AuthorizationDeniedException("SERVICE_IDENTITY_DENIED");
        }
    }

    private void requireBinding(ServiceIdentityPrincipal principal, ServicePolicySnapshot policy, String resourceKey) {
        registry.requireActive(policy, resourceKey);
        if (!principal.tenantId().equals(policy.catalogScope().tenantId()) || !policy.expiresAt().isAfter(clock.instant())) {
            throw new Rbac3AuthorizationClient.AuthorizationDeniedException("SERVICE_POLICY_BINDING_MISMATCH");
        }
    }
}

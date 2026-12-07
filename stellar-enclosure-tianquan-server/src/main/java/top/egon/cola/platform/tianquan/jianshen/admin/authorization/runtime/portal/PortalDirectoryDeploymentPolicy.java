package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog.PermissionRuntimeProperties;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog.PermissionRuntimeSnapshotRepository;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient.AuthorizationDeniedException;
import top.egon.cola.platform.tianquan.jianshen.starter.permission.PermissionPolicyRegistry;

@Component
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.portal-directory", name = "enabled", havingValue = "true")
public class PortalDirectoryDeploymentPolicy {
    private static final Set<String> RESOURCES = Set.of(PortalDirectoryMetadata.API, PortalDirectoryMetadata.TENANT,
            PortalDirectoryMetadata.SUBJECT, PortalDirectoryMetadata.APPLICATIONS, PortalDirectoryMetadata.EXPIRY,
            PortalDirectoryMetadata.APPLICATION_CODE);
    private static final long CACHE_TTL_NANOS = Duration.ofSeconds(5).toNanos();

    private final PermissionRuntimeProperties.Binding binding;
    private final PermissionRuntimeSnapshotRepository snapshots;
    private final PermissionPolicyRegistry registry;
    private final LongSupplier ticker;
    private final AtomicReference<VerifiedPolicy> verified = new AtomicReference<>();

    @Autowired
    public PortalDirectoryDeploymentPolicy(PortalDirectoryProperties directory, PermissionRuntimeProperties runtime,
            PermissionRuntimeSnapshotRepository snapshots, PermissionPolicyRegistry registry) {
        this(directory, runtime, snapshots, registry, System::nanoTime);
    }

    PortalDirectoryDeploymentPolicy(PortalDirectoryProperties directory, PermissionRuntimeProperties runtime,
            PermissionRuntimeSnapshotRepository snapshots, PermissionPolicyRegistry registry, LongSupplier ticker) {
        var matches = runtime.bindings().stream()
                .filter(candidate -> candidate.local()
                        && "tianquan-jianshen".equals(candidate.scope().applicationCode())
                        && directory.tenantId().equals(candidate.scope().tenantId())
                        && directory.issuer().equals(candidate.serviceIssuer()))
                .toList();
        if (matches.size() != 1) {
            throw new IllegalArgumentException("PORTAL_DIRECTORY_POLICY_BINDING_INVALID");
        }
        this.binding = matches.getFirst();
        this.snapshots = snapshots;
        this.registry = registry;
        this.ticker = ticker;
    }

    public void requireActive(Instant credentialExpiry) {
        try {
            long started = ticker.getAsLong();
            var cached = verified.get();
            if (cached != null && started - cached.started() < CACHE_TTL_NANOS) {
                var current = snapshots.revalidatePolicy(binding, credentialExpiry, cached.policy());
                if (current.isPresent()) {
                    requireResources(current.get());
                    return;
                }
                verified.compareAndSet(cached, null);
            }
            var policy = snapshots.policy(binding, credentialExpiry, RESOURCES);
            requireResources(policy);
            verified.set(new VerifiedPolicy(policy, started));
        } catch (AuthorizationDeniedException failure) {
            throw new Rbac3RuleViolation("AUTH_RUNTIME_POLICY_UNAVAILABLE");
        } catch (Rbac3RuleViolation failure) {
            if ("AUTH_DEPLOYMENT_BINDING_MISMATCH".equals(failure.reasonCode())) {
                throw new Rbac3RuleViolation("AUTH_RUNTIME_POLICY_UNAVAILABLE");
            }
            throw failure;
        }
    }

    private void requireResources(ServicePolicySnapshot policy) {
        for (String key : RESOURCES) {
            registry.requireActive(policy, key);
        }
    }

    private record VerifiedPolicy(ServicePolicySnapshot policy, long started) { }
}

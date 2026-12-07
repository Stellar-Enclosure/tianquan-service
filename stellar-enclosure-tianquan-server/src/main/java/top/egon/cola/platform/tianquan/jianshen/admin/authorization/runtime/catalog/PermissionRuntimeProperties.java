package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogScope;
import top.egon.cola.platform.tianquan.shoubing.starter.security.domain.DelegatedUserBindingVO;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/** Finite, deployment-owned runtime bindings. Request values never select identity or catalog authority. */
@ConfigurationProperties("egon.tianquan-jianshen.catalog-runtime")
public record PermissionRuntimeProperties(Duration snapshotTtl, List<Binding> bindings, SnapshotCache snapshotCache,
                                          Boolean verifyDeploymentBinding) {
    @ConstructorBinding
    public PermissionRuntimeProperties {
        snapshotTtl = snapshotTtl == null ? Duration.ofSeconds(30) : snapshotTtl;
        if (snapshotTtl.compareTo(Duration.ofSeconds(1)) < 0 || snapshotTtl.compareTo(Duration.ofMinutes(5)) > 0) {
            throw new IllegalArgumentException("catalog runtime snapshot TTL must be 1s..5m");
        }
        bindings = bindings == null ? List.of() : List.copyOf(bindings);
        if (bindings.size() > 256 || bindings.stream().map(Binding::identity).distinct().count() != bindings.size()) {
            throw new IllegalArgumentException("runtime bindings must be finite and unambiguous");
        }
        snapshotCache = snapshotCache == null ? new SnapshotCache(null, null) : snapshotCache;
        verifyDeploymentBinding = verifyDeploymentBinding == null ? Boolean.FALSE : verifyDeploymentBinding;
    }

    /** Preserves fresh reads and strict deployment binding for existing programmatic repository clients. */
    public PermissionRuntimeProperties(Duration snapshotTtl, List<Binding> bindings) {
        this(snapshotTtl, bindings, new SnapshotCache(Duration.ZERO, 5_000), Boolean.TRUE);
    }

    /** Preserves strict deployment binding for existing 3-arg programmatic repository clients. */
    public PermissionRuntimeProperties(Duration snapshotTtl, List<Binding> bindings, SnapshotCache snapshotCache) {
        this(snapshotTtl, bindings, snapshotCache, Boolean.TRUE);
    }

    public boolean isVerifyDeploymentBinding() {
        return Boolean.TRUE.equals(verifyDeploymentBinding);
    }

    public record SnapshotCache(Duration ttl, Integer maxSize) {
        public SnapshotCache {
            ttl = ttl == null ? Duration.ofSeconds(15) : ttl;
            maxSize = maxSize == null ? 5_000 : maxSize;
            if (ttl.isNegative() || maxSize < 1) {
                throw new IllegalArgumentException("runtime snapshot cache TTL must be nonnegative and max size must be positive");
            }
        }
    }

    public record Binding(CatalogScope scope, URI expectedResource, URI serviceIssuer, String serviceClientId,
            String serviceAppId, String sourceBusinessCode, String sourceApplicationCode, String sourceEnvironment,
            URI receiverResource, String producerId, String producerVersion, String artifactDigest,
            String policyDigest, String manifestDigest, boolean local, List<DelegatedUserBindingVO> delegatedUsers) {
        @ConstructorBinding
        public Binding {
            Objects.requireNonNull(scope, "scope");
            secure(expectedResource); secure(receiverResource); secure(serviceIssuer);
            for (String value : List.of(serviceClientId, serviceAppId, sourceBusinessCode, sourceApplicationCode,
                    sourceEnvironment, producerId)) {
                if (value.isBlank() || !value.equals(value.trim()) || value.length() > 200) {
                    throw new IllegalArgumentException("runtime binding identifier is invalid");
                }
            }
            if (producerVersion == null || !producerVersion.matches("[1-9][0-9]{0,18}")) {
                throw new IllegalArgumentException("runtime producer version is invalid");
            }
            Long.parseLong(producerVersion);
            for (String hash : List.of(artifactDigest, policyDigest, manifestDigest)) {
                if (!hash.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("runtime artifact digest is invalid");
            }
            delegatedUsers = delegatedUsers == null ? List.of() : List.copyOf(delegatedUsers);
            if (delegatedUsers.size() > 16 || delegatedUsers.stream().anyMatch(user -> serviceIssuer.equals(user.issuer()))
                    || delegatedUsers.stream().map(user -> user.issuer().toASCIIString() + "|" + user.resource().toASCIIString())
                    .distinct().count() != delegatedUsers.size()) {
                throw new IllegalArgumentException("runtime delegated USER bindings must be finite and unambiguous");
            }
        }

        public Binding(CatalogScope scope, URI expectedResource, URI serviceIssuer, String serviceClientId,
                String serviceAppId, String sourceBusinessCode, String sourceApplicationCode, String sourceEnvironment,
                URI receiverResource, String producerId, String producerVersion, String artifactDigest,
                String policyDigest, String manifestDigest, boolean local) {
            this(scope, expectedResource, serviceIssuer, serviceClientId, serviceAppId, sourceBusinessCode, sourceApplicationCode,
                    sourceEnvironment, receiverResource, producerId, producerVersion, artifactDigest, policyDigest, manifestDigest,
                    local, List.of());
        }

        boolean permitsUserAudience(Set<String> audiences) {
            return audiences.contains(expectedResource.toASCIIString()) || delegatedUsers.stream()
                    .anyMatch(user -> audiences.equals(Set.of(user.resource().toASCIIString())));
        }

        boolean permitsUserIssuer(String issuer) {
            return serviceIssuer.toASCIIString().equals(issuer) || delegatedUsers.stream()
                    .anyMatch(user -> user.issuer().toASCIIString().equals(issuer));
        }

        private String identity() {
            return serviceIssuer + "|" + serviceClientId + "|" + scope.tenantId() + "|" + receiverResource;
        }

        private static void secure(URI uri) {
            if (uri == null || !"https".equals(uri.getScheme()) || uri.getHost() == null
                    || uri.getUserInfo() != null || uri.getQuery() != null || uri.getFragment() != null) {
                throw new IllegalArgumentException("runtime binding URI must be exact HTTPS");
            }
        }
    }
}

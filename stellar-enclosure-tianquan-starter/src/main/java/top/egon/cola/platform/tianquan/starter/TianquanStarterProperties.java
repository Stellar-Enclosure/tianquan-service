package top.egon.cola.platform.tianquan.starter;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.jianshen.starter.field.FieldEnforcementMode;
import top.egon.cola.platform.tianquan.shoubing.starter.audit.OAuthUsageObservationProperties;

import java.time.Duration;

/**
 * Unified Tianquan IAM starter configuration properties bound under {@code egon.tianquan}.
 *
 * <p>Downstream services only declare {@code stellar-enclosure-tianquan-starter} and configure
 * {@code egon.tianquan.*}; pragmatic balanced defaults are mapped automatically onto the underlying
 * identity and authorization runtimes.</p>
 */
@Validated
@ConfigurationProperties("egon.tianquan")
public class TianquanStarterProperties {

    /** Whether the unified Tianquan IAM starter is enabled. */
    private boolean enabled;

    /** Base URL of the unified Tianquan IAM server (e.g. {@code http://tianquan-server:18120}). */
    private String serverUrl;

    /** Application code used for authorization snapshots, resource identification, and catalog sync. */
    private String appCode;

    /** Local JWKS cache lifetime for JWT signature verification. */
    @NotNull
    private Duration jwksCacheTtl = Duration.ofSeconds(300);

    /** Local short-TTL cache for token revocation/status checks. */
    @Valid
    @NotNull
    private final RevocationCache revocationCache = new RevocationCache();

    /** Local short-TTL cache for user authorization snapshots and service policies. */
    @Valid
    @NotNull
    private final SnapshotCache snapshotCache = new SnapshotCache();

    /** Token/authorization audit delivery settings. */
    @Valid
    @NotNull
    private final Audit audit = new Audit();

    /** Transport-boundary field enforcement settings. */
    @Valid
    @NotNull
    private final FieldEnforcement fieldEnforcement = new FieldEnforcement();

    /** Runtime policy verification settings. */
    @Valid
    @NotNull
    private final Runtime runtime = new Runtime();

    /** Startup permission catalog synchronization settings. */
    @Valid
    @NotNull
    private final CatalogSync catalogSync = new CatalogSync();

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getServerUrl() {
        return serverUrl;
    }

    public void setServerUrl(String serverUrl) {
        this.serverUrl = serverUrl;
    }

    public String getAppCode() {
        return appCode;
    }

    public void setAppCode(String appCode) {
        this.appCode = appCode;
    }

    public Duration getJwksCacheTtl() {
        return jwksCacheTtl;
    }

    public void setJwksCacheTtl(Duration jwksCacheTtl) {
        this.jwksCacheTtl = jwksCacheTtl == null ? Duration.ofSeconds(300) : jwksCacheTtl;
    }

    public RevocationCache getRevocationCache() {
        return revocationCache;
    }

    public SnapshotCache getSnapshotCache() {
        return snapshotCache;
    }

    public Audit getAudit() {
        return audit;
    }

    public FieldEnforcement getFieldEnforcement() {
        return fieldEnforcement;
    }

    public Runtime getRuntime() {
        return runtime;
    }

    public CatalogSync getCatalogSync() {
        return catalogSync;
    }

    /** Returns normalized {@code serverUrl} without a trailing slash, or {@code null} when blank. */
    public String normalizedServerUrl() {
        if (serverUrl == null || serverUrl.isBlank()) {
            return null;
        }
        String trimmed = serverUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed.isEmpty() ? null : trimmed;
    }

    /** Derives the default JWKS URI from {@code serverUrl}. */
    public String resolvedJwkSetUri() {
        String base = normalizedServerUrl();
        return base == null ? null : base + "/oauth2/jwks";
    }

    /** Resolves the catalog sync endpoint, falling back to {@code serverUrl}. */
    public String resolvedCatalogSyncEndpoint() {
        if (catalogSync.getEndpoint() != null && !catalogSync.getEndpoint().isBlank()) {
            return catalogSync.getEndpoint().trim();
        }
        return normalizedServerUrl();
    }

    public static class RevocationCache {
        @NotNull
        private Duration ttl = Duration.ofSeconds(15);

        @Min(1)
        private int maxSize = 10_000;

        public Duration getTtl() {
            return ttl;
        }

        public void setTtl(Duration ttl) {
            this.ttl = ttl == null ? Duration.ofSeconds(15) : ttl;
        }

        public int getMaxSize() {
            return maxSize;
        }

        public void setMaxSize(int maxSize) {
            this.maxSize = maxSize;
        }
    }

    public static class SnapshotCache {
        @NotNull
        private Duration ttl = Duration.ofSeconds(20);

        @Min(1)
        private int maxSize = 5_000;

        public Duration getTtl() {
            return ttl;
        }

        public void setTtl(Duration ttl) {
            this.ttl = ttl == null ? Duration.ofSeconds(20) : ttl;
        }

        public int getMaxSize() {
            return maxSize;
        }

        public void setMaxSize(int maxSize) {
            this.maxSize = maxSize;
        }
    }

    public static class Audit {
        private boolean enabled = true;

        @NotNull
        private OAuthUsageObservationProperties.DeliveryMode deliveryMode =
                OAuthUsageObservationProperties.DeliveryMode.ASYNC;

        @Positive
        private int asyncQueueCapacity = 4096;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public OAuthUsageObservationProperties.DeliveryMode getDeliveryMode() {
            return deliveryMode;
        }

        public void setDeliveryMode(OAuthUsageObservationProperties.DeliveryMode deliveryMode) {
            this.deliveryMode = deliveryMode == null
                    ? OAuthUsageObservationProperties.DeliveryMode.ASYNC
                    : deliveryMode;
        }

        public int getAsyncQueueCapacity() {
            return asyncQueueCapacity;
        }

        public void setAsyncQueueCapacity(int asyncQueueCapacity) {
            this.asyncQueueCapacity = asyncQueueCapacity;
        }
    }

    public static class FieldEnforcement {
        @NotNull
        private FieldEnforcementMode mode = FieldEnforcementMode.SENSITIVE_ONLY;

        public FieldEnforcementMode getMode() {
            return mode;
        }

        public void setMode(FieldEnforcementMode mode) {
            this.mode = mode == null ? FieldEnforcementMode.SENSITIVE_ONLY : mode;
        }
    }

    public static class Runtime {
        private boolean verifyDeploymentBinding = false;

        public boolean isVerifyDeploymentBinding() {
            return verifyDeploymentBinding;
        }

        public void setVerifyDeploymentBinding(boolean verifyDeploymentBinding) {
            this.verifyDeploymentBinding = verifyDeploymentBinding;
        }
    }

    public static class CatalogSync {
        private boolean onStartup = true;

        private String endpoint;

        public boolean isOnStartup() {
            return onStartup;
        }

        public void setOnStartup(boolean onStartup) {
            this.onStartup = onStartup;
        }

        public String getEndpoint() {
            return endpoint;
        }

        public void setEndpoint(String endpoint) {
            this.endpoint = endpoint;
        }
    }
}

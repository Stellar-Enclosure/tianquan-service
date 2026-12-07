package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.experimental.Accessors;
import org.springframework.boot.context.properties.ConfigurationProperties;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Accessors(chain = true)
@Builder
@ConfigurationProperties(TenantIngressProperties.PREFIX)
public class TenantIngressProperties {
    public static final String PREFIX = "egon.cola.platform.tianquan.shoubing.tenant-ingress";
    public static final int PORT = 18128;
    private boolean enabled;
    private TenantIngressReceiverEnum receiver;
    @Builder.Default
    private List<String> trustedPeerCidrs = List.of();
    private String instanceId;
    private URI feedUrl;
    private String feedRegistrationId;
    private URI feedCredentialIssuer;
    private String feedControlTenantId;
    private URI feedAudience;
    @Builder.Default
    private ControlProperties control = new ControlProperties();
    @Builder.Default
    private List<TenantIngressReceiverEnum> additionalReceivers = List.of();

    /** Keeps the pre-control constructor available to callers of the existing Starter. */
    public TenantIngressProperties(boolean enabled, TenantIngressReceiverEnum receiver, List<String> trustedPeerCidrs,
            String instanceId, URI feedUrl, String feedRegistrationId, URI feedCredentialIssuer,
            String feedControlTenantId, URI feedAudience) {
        this(enabled, receiver, trustedPeerCidrs, instanceId, feedUrl, feedRegistrationId, feedCredentialIssuer,
                feedControlTenantId, feedAudience, new ControlProperties(), List.of());
    }

    /** Keeps the pre-additionalReceivers constructor available to callers of the existing Starter. */
    public TenantIngressProperties(boolean enabled, TenantIngressReceiverEnum receiver, List<String> trustedPeerCidrs,
            String instanceId, URI feedUrl, String feedRegistrationId, URI feedCredentialIssuer,
            String feedControlTenantId, URI feedAudience, ControlProperties control) {
        this(enabled, receiver, trustedPeerCidrs, instanceId, feedUrl, feedRegistrationId, feedCredentialIssuer,
                feedControlTenantId, feedAudience, control, List.of());
    }

    public List<TenantIngressReceiverEnum> allReceivers() {
        java.util.ArrayList<TenantIngressReceiverEnum> all = new java.util.ArrayList<>();
        if (receiver != null) {
            all.add(receiver);
        }
        if (additionalReceivers != null) {
            for (TenantIngressReceiverEnum extra : additionalReceivers) {
                if (extra != null && !all.contains(extra)) {
                    all.add(extra);
                }
            }
        }
        return List.copyOf(all);
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    @Accessors(chain = true)
    @Builder
    public static class ControlProperties {
        private boolean enabled;
        private String bindAddress;
        private String host;
        private String sslBundle;
        @Builder.Default
        private PublisherBindingDTO publisher = new PublisherBindingDTO();
    }

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    @Accessors(chain = true)
    @Builder
    public static class PublisherBindingDTO {
        private ServiceTokenContext context;
        private URI issuer;
        private String appId;
        private String clientId;
        private String sourceBizCode;
        private String sourceAppCode;
        private String environment;
        private String controlTenantId;
    }
}

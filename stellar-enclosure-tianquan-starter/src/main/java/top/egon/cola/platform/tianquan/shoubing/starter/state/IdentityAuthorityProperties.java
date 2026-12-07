package top.egon.cola.platform.tianquan.shoubing.starter.state;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.experimental.Accessors;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuthorityScopes;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpTransportBindingProperties.Reference;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpTransportBindingVO.Operation;

/** Immutable destinations are assembled once; no identity or authorization decisions are cached here. */
@Data
@Validated
@ConfigurationProperties("egon.cola.platform.tianquan.shoubing.authority")
public class IdentityAuthorityProperties {
    private URI baseUri;
    private Duration timeout = Duration.ofSeconds(2);
    @Valid
    @NotNull
    private Map<String, @NotNull @Valid Binding> bindings = new LinkedHashMap<>();

    @Data
    @NoArgsConstructor
    @AllArgsConstructor
    @Builder
    @Accessors(chain = true)
    public static class Binding {
        // Keep the established JavaBean setter descriptors for existing compiled callers.
        @Accessors(chain = false)
        private URI issuer;
        @Accessors(chain = false)
        private URI sourceResource;
        private URI targetIssuer;
        private URI targetResource;
        private String targetClientId;
        @Accessors(chain = false)
        private String registrationId;
        @Accessors(chain = false)
        private URI audience;
        @Accessors(chain = false)
        private ServiceTokenContext context;
        @Accessors(chain = false)
        private String tenantId;
        @Builder.Default
        @Accessors(chain = false)
        private Set<String> scopes = Set.of(IdentityAuthorityScopes.STATE_RESOLVE, IdentityAuthorityScopes.AUDIT_APPEND);
        @Builder.Default
        @Accessors(chain = false)
        @NotNull
        private Map<@NotNull Operation, @NotNull @Valid Reference> transportBindings = new LinkedHashMap<>();
    }
}

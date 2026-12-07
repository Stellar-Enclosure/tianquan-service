package top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl;

import java.net.URI;
import java.util.List;
import java.util.Objects;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;

/** Finite USER-only state verification delegation. The empty default grants no foreign authority. */
@ConfigurationProperties(prefix = "egon.tianquan-shoubing.foreign-user-authority", ignoreUnknownFields = false)
@Validated
public record OAuthForeignUserAuthorityProperties(@NotNull @Size(max = 416) List<@Valid Binding> bindings) {
    public static final String BEAN_NAME = "egon.tianquan-shoubing.foreign-user-authority-"
            + "top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthForeignUserAuthorityProperties";

    public OAuthForeignUserAuthorityProperties {
        if (bindings != null && bindings.stream().anyMatch(Objects::isNull)) throw invalid();
        bindings = bindings == null ? List.of() : List.copyOf(bindings);
        if (bindings.size() > 416 || bindings.stream().filter(binding -> binding.targetIssuer() == null).count() > 16
                || bindings.stream().map(Binding::id).distinct().count() != bindings.size()
                || bindings.stream().map(Binding::identity).distinct().count() != bindings.size()) {
            throw invalid();
        }
    }

    public record Binding(@NotBlank String id, @NotNull URI issuer, @Positive long tenantId,
            @NotBlank String callerClientId, @NotBlank String callerAppId,
            @NotNull URI callerSourceResource, @NotNull URI targetResource, @NotBlank String publicClientId, URI targetIssuer) {
        @ConstructorBinding
        public Binding {
            identifier(id); identifier(callerClientId); identifier(callerAppId); identifier(publicClientId);
            secure(issuer); secure(callerSourceResource); secure(targetResource);
            if (tenantId <= 0 || targetIssuer == null && callerSourceResource.equals(targetResource)
                    || targetIssuer != null && (!OAuthHumanIssuerBindingBO.isHumanOrigin(targetIssuer)
                            || !("/tenants/" + tenantId).equals(issuer.getRawPath()))) {
                throw invalid();
            }
        }

        public Binding(String id, URI issuer, long tenantId, String callerClientId, String callerAppId,
                URI callerSourceResource, URI targetResource, String publicClientId) {
            this(id, issuer, tenantId, callerClientId, callerAppId, callerSourceResource, targetResource, publicClientId, null);
        }

        public URI proofIssuer() { return targetIssuer == null ? issuer : targetIssuer; }

        private String identity() {
            return issuer + "|" + tenantId + "|" + callerClientId + "|" + callerAppId + "|"
                    + callerSourceResource + "|" + targetResource;
        }
    }

    private static void identifier(String value) {
        if (value == null || !value.matches("[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")) throw invalid();
    }

    private static void secure(URI uri) {
        if (uri == null || !"https".equals(uri.getScheme()) || uri.getHost() == null || uri.getUserInfo() != null
                || uri.getQuery() != null || uri.getFragment() != null || !uri.normalize().equals(uri)
                || uri.toASCIIString().length() > 2048) throw invalid();
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("OAUTH_FOREIGN_USER_AUTHORITY_BINDINGS_INVALID");
    }
}

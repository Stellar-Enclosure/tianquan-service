package top.egon.cola.platform.tianquan.shoubing.admin.oauth.config;

import java.net.URI;
import java.util.List;
import java.util.Objects;
import org.springframework.boot.context.properties.ConfigurationProperties;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;

@ConfigurationProperties(prefix = "egon.tianquan-shoubing.oauth.human-issuer", ignoreUnknownFields = false)
public record OAuthHumanIssuerProperties(List<OAuthHumanIssuerBindingBO> bindings) {
    public OAuthHumanIssuerProperties {
        bindings = bindings == null ? List.of() : List.copyOf(bindings);
        if (bindings.stream().map(OAuthHumanIssuerBindingBO::issuer).distinct().count() != bindings.size()
                || bindings.stream().map(OAuthHumanIssuerBindingBO::tenantId).distinct().count() != bindings.size()) {
            throw new IllegalArgumentException("OAUTH_HUMAN_ISSUER_BINDINGS_INVALID");
        }
    }

    public OAuthHumanIssuerBindingBO forIssuer(URI issuer) {
        return bindings.stream().filter(binding -> binding.issuer().toASCIIString().equals(issuer.toASCIIString()))
                .findFirst().orElse(null);
    }

    public OAuthHumanIssuerBindingBO forTenant(Long tenantId) {
        return bindings.stream().filter(binding -> Objects.equals(binding.tenantId(), tenantId)).findFirst().orElse(null);
    }
}

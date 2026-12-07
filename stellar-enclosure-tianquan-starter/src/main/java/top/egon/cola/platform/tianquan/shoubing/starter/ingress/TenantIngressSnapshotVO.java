package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

public record TenantIngressSnapshotVO(String identityTenantId, String host, String authHost, String revision,
        Map<String, TenantIngressAppVO> apps, Map<String, String> configs,
        Map<String, TenantIngressIssuerBindingVO> issuerBindings) {
    public TenantIngressSnapshotVO {
        apps = Map.copyOf(apps);
        configs = Map.copyOf(configs);
        issuerBindings = Map.copyOf(issuerBindings);
    }

    public URI humanIssuer() {
        return URI.create("https://" + authHost);
    }

    public Set<String> allowedOrigins() {
        return Set.of("https://" + host);
    }

    public String configJson(String appCode) {
        return configs.get(appCode);
    }

    public Optional<TenantIngressIssuerBindingVO> issuerBinding(String appCode) {
        return Optional.ofNullable(issuerBindings.get(appCode));
    }
}

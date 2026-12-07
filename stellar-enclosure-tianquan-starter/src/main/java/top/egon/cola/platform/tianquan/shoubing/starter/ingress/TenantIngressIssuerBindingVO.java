package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;

public record TenantIngressIssuerBindingVO(URI issuer, URI audience, String clientId) {
}

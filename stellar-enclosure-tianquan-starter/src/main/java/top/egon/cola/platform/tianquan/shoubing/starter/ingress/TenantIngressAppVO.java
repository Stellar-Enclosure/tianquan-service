package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.util.Set;

public record TenantIngressAppVO(String appCode, boolean enabled, Set<String> routes) {
    public TenantIngressAppVO {
        routes = Set.copyOf(routes);
    }
}

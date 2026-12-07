package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Optional;

/** Pinned once before authentication and retained for the lifetime of this HTTP request. */
public record TenantIngressRequestContextVO(String host, String appCode, String revision, String digest,
        TenantIngressRouteKindEnum routeKind, TenantIngressSnapshotVO snapshot) {
    private static final String ATTRIBUTE = TenantIngressRequestContextVO.class.getName();

    public static Optional<TenantIngressRequestContextVO> find(HttpServletRequest request) {
        if (request.getAttribute(ATTRIBUTE) instanceof TenantIngressRequestContextVO context) {
            return Optional.of(context);
        }
        return Optional.empty();
    }

    static void bind(HttpServletRequest request, TenantIngressRequestContextVO context) {
        request.setAttribute(ATTRIBUTE, context);
    }

    public String identityTenantId() {
        return snapshot.identityTenantId();
    }
}

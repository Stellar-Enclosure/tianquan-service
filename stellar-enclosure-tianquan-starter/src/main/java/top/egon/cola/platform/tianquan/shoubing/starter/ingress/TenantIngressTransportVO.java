package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import jakarta.servlet.http.HttpServletRequest;
import java.util.List;

/** Original container evidence collected before forwarding can alter servlet properties. */
public record TenantIngressTransportVO(boolean tenantConnector, int socketLocalPort, String socketPeerAddress,
        List<String> rawAuthorities) {
    private static final String ATTRIBUTE = TenantIngressTransportVO.class.getName();

    public TenantIngressTransportVO {
        rawAuthorities = List.copyOf(rawAuthorities);
    }

    public static void capture(HttpServletRequest request, boolean tenantConnector, int socketLocalPort,
            String socketPeerAddress, List<String> rawAuthorities) {
        if (request.getAttribute(ATTRIBUTE) == null) {
            request.setAttribute(ATTRIBUTE, new TenantIngressTransportVO(
                    tenantConnector, socketLocalPort, socketPeerAddress, rawAuthorities));
        }
    }

    static TenantIngressTransportVO find(HttpServletRequest request) {
        return request.getAttribute(ATTRIBUTE) instanceof TenantIngressTransportVO transport ? transport : null;
    }
}

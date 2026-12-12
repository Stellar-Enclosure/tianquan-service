package top.egon.cola.platform.tianquan.domain.gateway;

import java.util.List;

public interface TenantGatewayRouteGateway {

    record RouteSyncResult(
            String status,
            String message,
            List<String> routes,
            String domain
    ) {}

    boolean isEnabled();

    String namespace();

    String gatewayName();

    String baseDomain();

    String buildDomain(String subdomain);

    RouteSyncResult syncTenantRoutes(String tenantCode, String subdomain, String status, List<String> subscribedApps);

    RouteSyncResult deleteTenantRoutes(String tenantCode);
}

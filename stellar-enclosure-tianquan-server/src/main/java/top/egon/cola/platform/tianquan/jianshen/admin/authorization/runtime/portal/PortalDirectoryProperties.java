package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import java.net.URI;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "egon.tianquan-jianshen.portal-directory", ignoreUnknownFields = false)
public record PortalDirectoryProperties(
        boolean enabled,
        URI issuer,
        String tenantId,
        URI resource,
        List<String> applicationCodes) {

    public PortalDirectoryProperties {
        if (tenantId == null || !tenantId.matches("[1-9][0-9]{0,18}") || Long.parseLong(tenantId) <= 0
                || !isHttps(issuer) || !issuer.getPath().endsWith("/tenants/" + tenantId)
                || !isHttps(resource)
                || applicationCodes == null || applicationCodes.isEmpty() || applicationCodes.size() > 32
                || applicationCodes.stream().anyMatch(code -> code == null || !code.matches("[a-z][a-z0-9-]{0,127}"))
                || applicationCodes.stream().distinct().count() != applicationCodes.size()) {
            throw new IllegalArgumentException("PORTAL_DIRECTORY_BINDING_INVALID");
        }
        applicationCodes = List.copyOf(applicationCodes);
    }

    private static boolean isHttps(URI uri) {
        return uri != null && "https".equals(uri.getScheme()) && uri.getHost() != null
                && uri.getUserInfo() == null && uri.getQuery() == null && uri.getFragment() == null
                && uri.equals(uri.normalize()) && uri.toASCIIString().length() <= 2048;
    }
}

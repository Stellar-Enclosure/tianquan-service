package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import java.util.List;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.LocalizedText;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionMessage;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

@PermissionMessage(pageCode = "permission.runtime", key = "portalApplicationList", defaultLocale = "en",
        defaults = @LocalizedText(locale = "en", text = "Accessible Portal applications"))
public record PortalDirectoryView(
        @PermissionResource(key = PortalDirectoryMetadata.TENANT, type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.tenantId", access = ResourceAccess.PUBLIC)
        String tenantId,
        @PermissionResource(key = PortalDirectoryMetadata.SUBJECT, type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.subject", access = ResourceAccess.PUBLIC)
        String subject,
        @PermissionResource(key = PortalDirectoryMetadata.APPLICATIONS, type = ResourceType.FIELD,
                labelPage = "permission.runtime", labelKey = "portalApplicationList", access = ResourceAccess.PUBLIC)
        List<Application> applications,
        @PermissionResource(key = PortalDirectoryMetadata.EXPIRY, type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.expiresAt", access = ResourceAccess.PUBLIC)
        String expiresAt) {

    public PortalDirectoryView {
        applications = List.copyOf(applications);
    }

    public record Application(
            @PermissionResource(key = PortalDirectoryMetadata.APPLICATION_CODE, type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.applicationCode", access = ResourceAccess.PUBLIC)
            String applicationCode) { }
}

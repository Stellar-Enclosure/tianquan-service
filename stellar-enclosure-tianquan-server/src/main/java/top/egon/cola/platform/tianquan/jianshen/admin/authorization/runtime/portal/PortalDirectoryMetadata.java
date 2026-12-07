package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import org.springframework.web.bind.annotation.GetMapping;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.LocalizedText;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionMessage;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

/** Compile-time registration for the native Portal directory filter. */
@PermissionMessage(pageCode = "permission.runtime", key = "portalApplications", defaultLocale = "en",
        defaults = @LocalizedText(locale = "en", text = "Read the current user's Portal application access"))
public final class PortalDirectoryMetadata {
    public static final String PATH = "/api/v1/portal/applications";
    static final String API = "tianquan-jianshen.api.portal.currentApplications";
    static final String TENANT = "tianquan-jianshen.field.portal.directory.tenantId";
    static final String SUBJECT = "tianquan-jianshen.field.portal.directory.subject";
    static final String APPLICATIONS = "tianquan-jianshen.field.portal.directory.applications";
    static final String EXPIRY = "tianquan-jianshen.field.portal.directory.expiresAt";
    static final String APPLICATION_CODE = "tianquan-jianshen.field.portal.application.applicationCode";

    private PortalDirectoryMetadata() { }

    @GetMapping(PATH)
    @PermissionResource(key = API, type = ResourceType.API, labelPage = "permission.runtime",
            labelKey = "portalApplications", access = ResourceAccess.PUBLIC,
            allowedPrincipals = PermissionManifest.PrincipalType.USER, oauthScopes = "portal:entry")
    public static void applications() {
        throw new UnsupportedOperationException("metadata only");
    }
}

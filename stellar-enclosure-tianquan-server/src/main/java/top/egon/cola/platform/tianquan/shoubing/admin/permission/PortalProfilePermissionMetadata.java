package top.egon.cola.platform.tianquan.shoubing.admin.permission;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

/** Compile-time resources for the dedicated Portal bearer endpoint. */
public final class PortalProfilePermissionMetadata {
    public static final String PATH = "/api/v1/portal/profile";
    public static final String SCOPE = "portal:entry";

    private PortalProfilePermissionMetadata() { }

    @GetMapping(PATH)
    @PermissionResource(key = "tianquan-shoubing.api.portalProfile.get", type = ResourceType.API,
            labelPage = "identity.permissions", labelKey = "api.portalProfile.get", access = ResourceAccess.PUBLIC,
            allowedPrincipals = PermissionManifest.PrincipalType.USER, oauthScopes = SCOPE)
    public static void get() {
        throw new UnsupportedOperationException("metadata only");
    }

    @PatchMapping(PATH)
    @PermissionResource(key = "tianquan-shoubing.api.portalProfile.patch", type = ResourceType.API,
            labelPage = "identity.permissions", labelKey = "api.portalProfile.patch", access = ResourceAccess.PUBLIC,
            allowedPrincipals = PermissionManifest.PrincipalType.USER, oauthScopes = SCOPE)
    public static void patch() {
        throw new UnsupportedOperationException("metadata only");
    }
}

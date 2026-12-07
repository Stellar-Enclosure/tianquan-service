package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.shoubing.admin.permission.IdentityPermissionCodes;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.support.validation.IdentityMobile;

/**
 * 创建统一身份用户的输入数据。
 *
 * <p>Input data for creating an identity user.</p>
 */
public record CreateIdentityUserDTO(
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.username", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.username")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @NotBlank String username,
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.displayName", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.displayName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @NotBlank String displayName,
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.mobile", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.mobile")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @IdentityMobile String mobile,
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.email", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.email")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @Size(max = 254) @Email String email,
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.avatarUrl", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.avatarUrl")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @Size(max = 2048) String avatarUrl,
        @PermissionResource(key = "tianquan-shoubing.field.CreateIdentityUserDTO.gender", type = ResourceType.FIELD,
                labelPage = "identity.permissions", labelKey = "field.gender")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = IdentityPermissionCodes.IDENTITY_USER_CREATE))
        @Pattern(regexp = "|MALE|FEMALE|UNDISCLOSED") String gender
) {
    public CreateIdentityUserDTO(String username, String displayName) {
        this(username, displayName, null, null, null, null);
    }
}

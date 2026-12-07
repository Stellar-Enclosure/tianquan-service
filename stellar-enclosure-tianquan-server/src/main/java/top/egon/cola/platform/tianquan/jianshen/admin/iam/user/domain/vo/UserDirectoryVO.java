package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionMode;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;

/**
 * Member view composed from local personnel and current tenant identity data.
 */
public record UserDirectoryVO(
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.userId", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.userId")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String userId,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.identitySub", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.identitySub")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String identitySub,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.status", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.status")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String status,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.authVersion", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.authVersion")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.NUMBER,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        long authVersion,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.employeeNo", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.employeeNo")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String employeeNo,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.realName", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.realName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String realName,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.username", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.username")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String username,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.displayName", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.displayName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String displayName,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.mobile", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.mobile")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String mobile,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.email", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.email")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String email,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.gender", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.gender")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String gender,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.avatarUrl", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.avatarUrl")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String avatarUrl,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.accountStatus", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.accountStatus")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String accountStatus,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.companyId", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.companyId")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String companyId,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.companyName", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.companyName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String companyName,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.departmentId", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.departmentId")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String departmentId,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.departmentName", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.departmentName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String departmentName,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.departmentPath", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.departmentPath")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String departmentPath,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.positionId", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.positionId")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String positionId,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.positionName", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.positionName")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        String positionName,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.joinedAt", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.joinedAt")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        @com.fasterxml.jackson.annotation.JsonFormat(shape = com.fasterxml.jackson.annotation.JsonFormat.Shape.STRING)
        java.time.LocalDate joinedAt,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.UserDirectoryVO.roleBindingCount", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.roleBindingCount")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.NUMBER,
                plainRead = @PermissionGroup(mode = PermissionMode.ANY, codes = {"system:user-status:manage", "system:user:manage", "system:user:read"}))
        long roleBindingCount
) {
    public UserDirectoryVO(String userId, String identitySub, String status, long authVersion) {
        this(userId, identitySub, status, authVersion, null, null);
    }

    public UserDirectoryVO(String userId, String identitySub, String status, long authVersion,
                           String employeeNo, String realName) {
        this(userId, identitySub, status, authVersion, employeeNo, realName, null, null, null, null, null, null, null, null, null, null, null, null, null, null, null, 0);
    }
}

package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record LoginAccountCandidateQueryDTO(
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.LoginAccountCandidateQueryDTO.mobile", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.mobile")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = "system:user:manage"))
        @NotBlank @Size(max = 128) String mobile,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.LoginAccountCandidateQueryDTO.currentUserId", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.currentUserId")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = "system:user:manage"))
        @Pattern(regexp = "[1-9][0-9]{0,18}") String currentUserId) {
}

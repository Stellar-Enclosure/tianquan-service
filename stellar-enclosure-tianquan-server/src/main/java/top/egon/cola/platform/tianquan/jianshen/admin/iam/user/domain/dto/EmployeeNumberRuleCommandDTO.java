package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;

public record EmployeeNumberRuleCommandDTO(
        @NotNull @Size(max = 48)
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.EmployeeNumberRuleCommandDTO.prefixRule", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.prefixRule")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
                write = @PermissionGroup(codes = "system:user:manage"))
        @Pattern(regexp = EmployeeNumberRuleCommandDTO.PREFIX_PATTERN) String prefixRule,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.EmployeeNumberRuleCommandDTO.sequenceDigits", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.sequenceDigits")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.NUMBER,
                write = @PermissionGroup(codes = "system:user:manage"))
        @NotNull @Min(1) @Max(16) Integer sequenceDigits,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.EmployeeNumberRuleCommandDTO.expectedVersion", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.expectedVersion")
        @FieldPermissions(valueType = PermissionManifest.JsonFieldType.NUMBER,
                write = @PermissionGroup(codes = "system:user:manage"))
        @PositiveOrZero @NotNull(groups = Update.class) Long expectedVersion) {
    public static final String PREFIX_PATTERN = "^(?:[A-Za-z0-9_-]|\\{(?:YYYY|YY|MM|DD)\\})*$";

    public interface Update { }
}

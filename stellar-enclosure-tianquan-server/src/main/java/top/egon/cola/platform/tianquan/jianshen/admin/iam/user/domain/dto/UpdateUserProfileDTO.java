package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.experimental.Accessors;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Accessors(chain = true)
@Builder
public class UpdateUserProfileDTO {
    @NotBlank @Size(max = 128)
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.realName", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.realName")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String realName;
    @Size(max = 128)
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.displayName", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.displayName")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String displayName;
    @Email @Size(max = 254)
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.email", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.email")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String email;
    @Pattern(regexp = "MALE|FEMALE|UNDISCLOSED")
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.gender", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.gender")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String gender;
    @NotNull @Pattern(regexp = "[1-9][0-9]{0,18}")
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.companyId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.companyId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String companyId;
    @NotNull @Pattern(regexp = "[1-9][0-9]{0,18}")
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.departmentId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.departmentId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String departmentId;
    @Pattern(regexp = "[1-9][0-9]{0,18}")
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.positionId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.positionId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    private String positionId;
    @NotNull @PositiveOrZero
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.UpdateUserProfileDTO.expectedAuthVersion", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.expectedAuthVersion")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.NUMBER,
            write = @PermissionGroup(codes = "system:user:manage"))
    private Long expectedAuthVersion;
    @JsonIgnore private boolean displayNameSupplied;
    @JsonIgnore private boolean emailSupplied;
    @JsonIgnore private boolean genderSupplied;

    @JsonSetter(value = "displayName", nulls = Nulls.SET)
    public UpdateUserProfileDTO setDisplayName(String value) {
        displayName = value;
        displayNameSupplied = true;
        return this;
    }

    @JsonSetter(value = "email", nulls = Nulls.SET)
    public UpdateUserProfileDTO setEmail(String value) {
        email = value;
        emailSupplied = true;
        return this;
    }

    @JsonSetter(value = "gender", nulls = Nulls.SET)
    public UpdateUserProfileDTO setGender(String value) {
        gender = value;
        genderSupplied = true;
        return this;
    }
}

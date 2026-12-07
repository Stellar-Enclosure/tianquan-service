package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionGroup;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.annotation.Nulls;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.experimental.Accessors;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Size;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.NotNull;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;

/** Command for creating an RBAC membership bound to an Tianquan-Shoubing subject. */
@Getter
@Accessors(fluent = true)
@NoArgsConstructor
@JsonInclude(JsonInclude.Include.NON_NULL)
public class CreateUserCommandDTO {
    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.identitySub", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.identitySub")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = {"system:user:manage"}))
    @NotBlank
    @JsonProperty
    private String identitySub;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.status", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.status")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = {"system:user:manage"}))
    @JsonProperty
    private UserStatusEnum status;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.realName", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.realName")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Size(max = 128) @NotBlank(groups = Personnel.class)
    @JsonProperty
    private String realName;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.displayName", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.displayName")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Size(max = 128)
    @JsonProperty
    private String displayName;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.email", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.email")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Email @Size(max = 254)
    @JsonProperty
    private String email;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.gender", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.gender")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Pattern(regexp = "MALE|FEMALE|UNDISCLOSED")
    @JsonProperty
    private String gender;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.companyId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.companyId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Pattern(regexp = "[1-9][0-9]{0,18}") @NotNull(groups = Personnel.class)
    @JsonProperty
    private String companyId;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.departmentId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.departmentId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Pattern(regexp = "[1-9][0-9]{0,18}") @NotNull(groups = Personnel.class)
    @JsonProperty
    private String departmentId;

    @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.dto.CreateUserCommandDTO.positionId", type = ResourceType.FIELD,
            labelPage = "tianquan-jianshen.permissions", labelKey = "field.positionId")
    @FieldPermissions(valueType = PermissionManifest.JsonFieldType.STRING,
            write = @PermissionGroup(codes = "system:user:manage"))
    @Pattern(regexp = "[1-9][0-9]{0,18}")
    @JsonProperty
    private String positionId;

    @JsonIgnore
    @Getter(AccessLevel.NONE)
    private boolean personnelFieldsSupplied;

    public interface Personnel { }

    public CreateUserCommandDTO(String identitySub, UserStatusEnum status) {
        this.identitySub = identitySub;
        this.status = status;
    }

    public CreateUserCommandDTO(String identitySub, UserStatusEnum status, String realName, String displayName,
                                String email, String gender, String companyId, String departmentId, String positionId) {
        this(identitySub, status);
        this.realName = realName;
        this.displayName = displayName;
        this.email = email;
        this.gender = gender;
        this.companyId = companyId;
        this.departmentId = departmentId;
        this.positionId = positionId;
        personnelFieldsSupplied = true;
    }

    public boolean usesPersonnelCommand() {
        return status == null || personnelFieldsSupplied;
    }

    @JsonSetter(value = "realName", nulls = Nulls.SET)
    public void setRealName(String value) {
        realName = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "displayName", nulls = Nulls.SET)
    public void setDisplayName(String value) {
        displayName = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "email", nulls = Nulls.SET)
    public void setEmail(String value) {
        email = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "gender", nulls = Nulls.SET)
    public void setGender(String value) {
        gender = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "companyId", nulls = Nulls.SET)
    public void setCompanyId(String value) {
        companyId = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "departmentId", nulls = Nulls.SET)
    public void setDepartmentId(String value) {
        departmentId = value;
        personnelFieldsSupplied = true;
    }

    @JsonSetter(value = "positionId", nulls = Nulls.SET)
    public void setPositionId(String value) {
        positionId = value;
        personnelFieldsSupplied = true;
    }
}

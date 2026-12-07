package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.controller;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionMode;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.EmployeeNumberRuleCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.LoginAccountCandidateQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UpdateUserProfileDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.EmployeeNumberRuleVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.LoginAccountCandidatesVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.PersonnelOptionsVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UserPersonnelQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service.EmployeeNumberRuleService;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service.UserPersonnelQueryService;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.component.common.core.pojo.ResultRecord;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.organization.domain.vo.DirectoryPageVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.organization.snapshot.service.DirectoryCommandService;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.CreateUserCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UpdateUserCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UserStatusCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.UserDirectoryVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service.UserCrudFacade;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.tenant.domain.TenantContext;
import top.egon.cola.platform.tianquan.jianshen.starter.security.CurrentRbac3User;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3UserDetails;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.RequiresPermissions;

/** RBAC-only user membership administration. Tianquan-Shoubing owns credentials and profile data. */
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@RestController("userController")
@RequestMapping("/api/tianquan-jianshen/v1/iam")
@Tag(name = "iam-user", description = "IAM用户成员接口组")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan-jianshen",
        entityDomainName = "Tianquan-Jianshen权限实体域",
        interfaceGroupCode = "iam"
)
public class UserController {

    @Qualifier("defaultDirectoryCommandService")
    private final DirectoryCommandService commandPort;
    @Qualifier("userCrudFacade")
    private final UserCrudFacade users;
    @Qualifier("userPersonnelQueryService")
    private final UserPersonnelQueryService personnel;
    @Qualifier("employeeNumberRuleService")
    private final EmployeeNumberRuleService employeeNumbers;

    @PermissionResource(key = "tianquan-jianshen.api.User.users", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.users")
    @GetMapping("/users")
    @RequiresPermissions(codes = "system:user:read")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-list-v1",
            summary = "分页查询租户用户",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<DirectoryPageVO<UserDirectoryVO>> users(
            @RequestParam(required = false) String query,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) String orgUnitId,
            @RequestParam(required = false) String companyId,
            @RequestParam(required = false) String departmentId,
            @RequestParam(required = false) String positionId,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "20") int size) {
        String keyword = query == null || query.isBlank() ? null : query.trim();
        if (keyword != null && keyword.length() > 200) throw new IllegalArgumentException("keyword too long");
        var filter = new UserPersonnelQueryDTO(keyword, optionalId(companyId), optionalId(departmentId),
                optionalId(orgUnitId), optionalId(positionId), status == null || status.isBlank() ? null
                : UserStatusEnum.valueOf(status.trim().toUpperCase(java.util.Locale.ROOT)));
        return ResultRecord.success(personnel.find(Long.parseLong(tenantId()), filter, page, size));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.create", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.create")
    @PostMapping("/users")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-create-v1",
            summary = "创建RBAC用户成员",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<UserDirectoryVO> create(
            @Valid @RequestBody CreateUserCommandDTO command,
            @RequestHeader(name = "Idempotency-Key", required = false) String requestKey) {
        long tenant = Long.parseLong(tenantId());
        return ResultRecord.success(users.create(tenant, command, actor(), requestKey));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.user", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.user")
    @GetMapping("/users/{userId}")
    @RequiresPermissions(codes = "system:user:read")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-get-v1",
            summary = "查询RBAC用户成员",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<UserDirectoryVO> user(@PathVariable String userId) {
        return ResultRecord.success(personnel.findOne(Long.parseLong(tenantId()), requireId(userId)));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.update", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.update")
    @PutMapping("/users/{userId}")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-update-v1",
            summary = "更新RBAC用户成员绑定",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<UserDirectoryVO> update(
            @PathVariable Long userId,
            @Valid @RequestBody UpdateUserCommandDTO command
            ) {
        return ResultRecord.success(users.update(Long.valueOf(tenantId()), userId, command,
                new CurrentRbac3User().require().rbac3UserId()));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.delete", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.delete")
    @DeleteMapping("/users/{userId}")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-delete-v1",
            summary = "归档RBAC用户成员",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<Void> delete(
            @PathVariable Long userId,
            @RequestParam long expectedAuthVersion) {
        users.delete(Long.valueOf(tenantId()), userId, expectedAuthVersion,
                new CurrentRbac3User().require().rbac3UserId());
        return ResultRecord.success(null);
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.changeStatus", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.changeStatus")
    @PutMapping("/users/{userId}/status")
    @RequiresPermissions(codes = "system:user-status:manage")
    @Operation(
            operationId = "tianquan-jianshen-iam-user-status-v1",
            summary = "变更RBAC用户成员状态",
            tags = {"tianquan-jianshen", "iam", "user"}
    )
    @EgonGatewayPolicy(
            exposure = EgonGatewayPolicy.Exposure.EXTERNAL
    )
    public ResultRecord<UserDirectoryVO> changeStatus(
            @PathVariable String userId,
            @Valid @RequestBody UserStatusCommandDTO command
            ) {
        return ResultRecord.success(commandPort.changeUserStatus(
                tenantId(), userId, command, new CurrentRbac3User().require().rbac3UserId()));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.personnelOptions", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.personnelOptions")
    @GetMapping("/users/personnel-options")
    @RequiresPermissions(mode = PermissionMode.ANY, codes = {"system:user:read", "system:user:manage"})
    @Operation(operationId = "tianquan-jianshen-iam-user-personnel-options-v1", summary = "查询成员归属选项")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<PersonnelOptionsVO> personnelOptions() {
        return ResultRecord.success(personnel.options(Long.parseLong(tenantId())));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.loginAccountCandidates", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.loginAccountCandidates")
    @PostMapping("/users/login-account-candidates")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-user-login-account-candidates-v1", summary = "按手机号查找本租户登录账号")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<LoginAccountCandidatesVO> loginAccountCandidates(@RequestBody @Valid LoginAccountCandidateQueryDTO query) {
        return ResultRecord.success(personnel.candidates(Long.parseLong(tenantId()), query));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.updateProfile", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.updateProfile")
    @PutMapping("/users/{userId}/profile")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-user-profile-update-v1", summary = "更新租户成员档案")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<UserDirectoryVO> updateProfile(@PathVariable String userId,
                                                        @Valid @RequestBody UpdateUserProfileDTO command) {
        long tenant = Long.parseLong(tenantId());
        long member = requireId(userId);
        return ResultRecord.success(users.updateProfile(tenant, member, command, actor()));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.updateLoginAccount", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.updateLoginAccount")
    @PutMapping("/users/{userId}/login-account")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-user-login-account-update-v1", summary = "更换成员登录账号")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<UserDirectoryVO> updateLoginAccount(@PathVariable String userId,
                                                             @Valid @RequestBody UpdateUserCommandDTO command) {
        long tenant = Long.parseLong(tenantId());
        long member = requireId(userId);
        return ResultRecord.success(users.updateLoginAccount(tenant, member, command, actor()));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.employeeNumberRule", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.employeeNumberRule")
    @GetMapping("/users/employee-number-rule")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-employee-number-rule-get-v1", summary = "读取成员工号规则")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<EmployeeNumberRuleVO> employeeNumberRule() {
        return ResultRecord.success(employeeNumbers.read(Long.parseLong(tenantId())));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.updateEmployeeNumberRule", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.updateEmployeeNumberRule")
    @PutMapping("/users/employee-number-rule")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-employee-number-rule-update-v1", summary = "修改将来使用的成员工号规则")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<EmployeeNumberRuleVO> updateEmployeeNumberRule(
            @Validated({jakarta.validation.groups.Default.class, EmployeeNumberRuleCommandDTO.Update.class})
            @RequestBody EmployeeNumberRuleCommandDTO command) {
        return ResultRecord.success(employeeNumbers.update(Long.parseLong(tenantId()), command));
    }

    @PermissionResource(key = "tianquan-jianshen.api.User.previewEmployeeNumberRule", type = ResourceType.API,
            labelPage = "tianquan-jianshen.permissions", labelKey = "api.User.previewEmployeeNumberRule")
    @PostMapping("/users/employee-number-rule/preview")
    @RequiresPermissions(codes = "system:user:manage")
    @Operation(operationId = "tianquan-jianshen-iam-employee-number-rule-preview-v1", summary = "预览工号而不占号")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    public ResultRecord<EmployeeNumberRuleVO> previewEmployeeNumberRule(@RequestBody @Valid EmployeeNumberRuleCommandDTO command) {
        return ResultRecord.success(employeeNumbers.preview(Long.parseLong(tenantId()), command));
    }

    private static String actor() {
        return new CurrentRbac3User().require().rbac3UserId();
    }

    private static Long optionalId(String value) {
        return value == null || value.isBlank() ? null : requireId(value);
    }

    private static long requireId(String value) {
        long id = Long.parseLong(value);
        if (id <= 0) throw new IllegalArgumentException("invalid directory identifier");
        return id;
    }

    private static String tenantId() {
        return TenantContext.requireCurrent().effectiveTenantId();
    }
}

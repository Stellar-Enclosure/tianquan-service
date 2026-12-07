package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

import java.util.List;

public record LoginAccountCandidatesVO(
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.candidates", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.candidates", access = ResourceAccess.PUBLIC)
        List<LoginAccountCandidateVO> candidates) {
    public LoginAccountCandidatesVO { candidates = List.copyOf(candidates); }

    public record LoginAccountCandidateVO(
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.identitySub", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.identitySub", access = ResourceAccess.PUBLIC)
            String identitySub,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.username", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.username", access = ResourceAccess.PUBLIC)
            String username,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.displayName", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.displayName", access = ResourceAccess.PUBLIC)
            String displayName,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.mobile", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.mobile", access = ResourceAccess.PUBLIC)
            String mobile,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.avatarUrl", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.avatarUrl", access = ResourceAccess.PUBLIC)
            String avatarUrl,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.accountStatus", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.accountStatus", access = ResourceAccess.PUBLIC)
            String accountStatus,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.availability", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.availability", access = ResourceAccess.PUBLIC)
            String availability,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO.employeeNo", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.employeeNo", access = ResourceAccess.PUBLIC)
            String employeeNo) {
    }
}

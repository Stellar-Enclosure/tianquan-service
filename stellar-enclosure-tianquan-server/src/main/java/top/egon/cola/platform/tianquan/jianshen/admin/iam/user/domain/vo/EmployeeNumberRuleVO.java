package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

public record EmployeeNumberRuleVO(
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.prefixRule", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.prefixRule", access = ResourceAccess.PUBLIC)
        String prefixRule,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.sequenceDigits", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.sequenceDigits", access = ResourceAccess.PUBLIC)
        int sequenceDigits,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.version", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.version", access = ResourceAccess.PUBLIC)
        long version,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.previewEmployeeNo", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.previewEmployeeNo", access = ResourceAccess.PUBLIC)
        String previewEmployeeNo,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.length", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.length", access = ResourceAccess.PUBLIC)
        int length,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.EmployeeNumberRuleVO.timezone", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.timezone", access = ResourceAccess.PUBLIC)
        String timezone) {
}

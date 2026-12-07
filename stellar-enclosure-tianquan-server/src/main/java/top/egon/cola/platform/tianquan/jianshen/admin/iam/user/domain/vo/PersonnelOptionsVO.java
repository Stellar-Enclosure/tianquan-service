package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

import java.util.List;

public record PersonnelOptionsVO(
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.organizations", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.organizations", access = ResourceAccess.PUBLIC)
        List<OrganizationOptionVO> organizations,
        @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.positions", type = ResourceType.FIELD,
                labelPage = "tianquan-jianshen.permissions", labelKey = "field.positions", access = ResourceAccess.PUBLIC)
        List<PositionOptionVO> positions) {
    public PersonnelOptionsVO {
        organizations = List.copyOf(organizations);
        positions = List.copyOf(positions);
    }

    public record OrganizationOptionVO(
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.OrganizationOptionVO.orgUnitId", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.orgUnitId", access = ResourceAccess.PUBLIC)
            String orgUnitId,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.OrganizationOptionVO.type", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.type", access = ResourceAccess.PUBLIC)
            String type,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.OrganizationOptionVO.name", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.name", access = ResourceAccess.PUBLIC)
            String name,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.OrganizationOptionVO.parentId", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.parentId", access = ResourceAccess.PUBLIC)
            String parentId,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.OrganizationOptionVO.path", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.path", access = ResourceAccess.PUBLIC)
            String path) {
    }

    public record PositionOptionVO(
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.PositionOptionVO.positionId", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.positionId", access = ResourceAccess.PUBLIC)
            String positionId,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.PositionOptionVO.name", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.name", access = ResourceAccess.PUBLIC)
            String name,
            @PermissionResource(key = "tianquan-jianshen.field.iam.user.domain.vo.PersonnelOptionsVO.PositionOptionVO.orgUnitId", type = ResourceType.FIELD,
                    labelPage = "tianquan-jianshen.permissions", labelKey = "field.orgUnitId", access = ResourceAccess.PUBLIC)
            String orgUnitId) {
    }
}

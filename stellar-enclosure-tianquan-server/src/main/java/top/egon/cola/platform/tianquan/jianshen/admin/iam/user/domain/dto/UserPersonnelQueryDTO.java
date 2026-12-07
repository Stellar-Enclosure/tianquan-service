package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto;

import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;

public record UserPersonnelQueryDTO(
        @Size(max = 200) String keyword,
        @Positive Long companyId,
        @Positive Long departmentId,
        @Positive Long orgUnitId,
        @Positive Long positionId,
        UserStatusEnum status) {
}

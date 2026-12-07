package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UserPersonnelQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.PersonnelOptionsVO;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public interface UserPersonnelRepository {
    LocalPageVO local(@Positive long tenant, @NotNull @Valid UserPersonnelQueryDTO filter, @PositiveOrZero int offset, @PositiveOrZero int limit, @NotNull Instant now);

    Map<String, UserPO> matchingRemoteOnly(@Positive long tenant, @NotNull @Valid UserPersonnelQueryDTO filter, @NotNull @Size(max = 500) List<@NotBlank String> subjects, @NotNull Instant now);

    UserPO requireMember(@Positive long tenant, @Positive long userId);

    Optional<UserPO> findMemberBySubject(@Positive long tenant, @NotBlank String subject);

    PersonnelOptionsVO options(@Positive long tenant, @NotNull Instant now);

    Map<Long, PlacementVO> placements(@Positive long tenant, @NotNull List<@Positive Long> userIds, @NotNull Instant now);

    void replacePlacement(@Positive long tenant, @Positive long member, @Positive long companyId, @Positive long departmentId, @Positive Long positionId, @NotBlank String actor, @NotNull Instant now);

    public record LocalPageVO(List<UserPO> items, long total) { }

    public record PlacementVO(String companyId, String companyName, String departmentId, String departmentName,
                              String departmentPath, String positionId, String positionName, long roleBindingCount) { }
}

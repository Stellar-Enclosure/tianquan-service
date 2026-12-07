package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.converter;

import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import org.mapstruct.ReportingPolicy;
import top.egon.cola.component.common.core.converter.BaseForwardConverter;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.UserDirectoryVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.UserPersonnelRepository.PlacementVO;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile;

import java.time.LocalDate;
import java.time.ZoneOffset;

@Mapper(componentModel = "spring", unmappedTargetPolicy = ReportingPolicy.ERROR)
public interface UserDirectoryViewConverter
        extends BaseForwardConverter<UserDirectoryViewConverter.MemberProjectionBO, UserDirectoryVO> {
    @Override
    @Mapping(target = "userId", source = "member.id")
    @Mapping(target = "identitySub", source = "member.identitySub")
    @Mapping(target = "status", source = "member.status")
    @Mapping(target = "authVersion", source = "member.authVersion")
    @Mapping(target = "employeeNo", source = "member.employeeNo")
    @Mapping(target = "realName", source = "member.realName")
    @Mapping(target = "username", expression = "java(profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getUsername))")
    @Mapping(target = "displayName", expression = "java(prefer(source.member().getDisplayName(), profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getDisplayName)))")
    @Mapping(target = "mobile", expression = "java(profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getMobile))")
    @Mapping(target = "email", expression = "java(prefer(source.member().getEmail(), profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getEmail)))")
    @Mapping(target = "avatarUrl", expression = "java(profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getAvatarUrl))")
    @Mapping(target = "gender", expression = "java(prefer(source.member().getGender(), profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getGender)))")
    @Mapping(target = "accountStatus", expression = "java(profileValue(source, top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile::getStatus))")
    @Mapping(target = "companyId", source = "placement.companyId")
    @Mapping(target = "companyName", source = "placement.companyName")
    @Mapping(target = "departmentId", source = "placement.departmentId")
    @Mapping(target = "departmentName", source = "placement.departmentName")
    @Mapping(target = "departmentPath", source = "placement.departmentPath")
    @Mapping(target = "positionId", source = "placement.positionId")
    @Mapping(target = "positionName", source = "placement.positionName")
    @Mapping(target = "roleBindingCount", source = "placement.roleBindingCount")
    @Mapping(target = "joinedAt", expression = "java(joinedAt(source))")
    UserDirectoryVO toTarget(MemberProjectionBO source);

    default String profileValue(MemberProjectionBO source, java.util.function.Function<TenantIdentityProfile, String> reader) {
        if (source.identity() == null) return null;
        String value = reader.apply(source.identity());
        return value.isBlank() ? null : value;
    }

    default String prefer(String override, String base) { return override == null ? base : override; }

    default LocalDate joinedAt(MemberProjectionBO source) {
        return LocalDate.ofInstant(source.member().getCreatedAt(), ZoneOffset.UTC);
    }

    record MemberProjectionBO(UserPO member, TenantIdentityProfile identity, PlacementVO placement) { }
}

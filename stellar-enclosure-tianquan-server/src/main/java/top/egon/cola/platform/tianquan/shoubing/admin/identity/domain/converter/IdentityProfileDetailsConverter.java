package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.converter;

import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import top.egon.cola.component.common.core.converter.BaseForwardConverter;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.po.IdentityUserPO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.IdentityProfileDetailsVO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.PortalProfileVO;

@Mapper(componentModel = "spring")
public interface IdentityProfileDetailsConverter extends BaseForwardConverter<IdentityUserPO, IdentityProfileDetailsVO> {

    @Override
    @Mapping(target = "subject", source = "identitySub")
    IdentityProfileDetailsVO toTarget(IdentityUserPO source);

    @Mapping(target = "tenantId", source = "tenantId")
    PortalProfileVO toPortalProfile(IdentityProfileDetailsVO profile, String tenantId);
}

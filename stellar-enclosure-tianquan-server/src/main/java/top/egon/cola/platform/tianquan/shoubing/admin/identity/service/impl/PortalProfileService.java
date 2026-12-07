package top.egon.cola.platform.tianquan.shoubing.admin.identity.service.impl;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.bo.PortalProfileOwnerBO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.command.IdentityProfilePatchCommand;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.converter.IdentityProfileDetailsConverter;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.dto.UpdatePortalProfileDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.PortalProfileVO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityDirectoryContext;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repository.IdentityUserRepository;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUserStatus;

@Service("portalProfileService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
@Slf4j
public class PortalProfileService {
    @Qualifier("identityUserRepository")
    private final IdentityUserRepository users;
    @Qualifier("identityProfileDetailsConverterImpl")
    private final IdentityProfileDetailsConverter converter;
    @Qualifier("identityDirectoryContext")
    private final IdentityDirectoryContext directory;

    @Transactional(readOnly = true)
    public PortalProfileVO get(@NotNull @Valid PortalProfileOwnerBO owner) {
        var profile = users.findDetails(owner.subject())
                .filter(value -> IdentityUserStatus.ACTIVE.name().equals(value.status()))
                .orElseThrow(() -> new AccessDeniedException("PORTAL_PROFILE_OWNER_NOT_ACTIVE"));
        return converter.toPortalProfile(profile, owner.tenantId());
    }

    @Transactional
    public PortalProfileVO update(@NotNull @Valid PortalProfileOwnerBO owner, @NotNull @Valid UpdatePortalProfileDTO input) {
        var current = users.findByIdentitySub(owner.subject())
                .filter(user -> user.status() == IdentityUserStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("PORTAL_PROFILE_OWNER_NOT_ACTIVE"));
        if (current.version() != input.getExpectedVersion()) {
            throw new OptimisticLockingFailureException("Portal profile changed");
        }
        var update = current.administrativelyUpdated(input.getDisplayName(), current.status(), false);
        var patch = IdentityProfilePatchCommand.normalized(input.getMobile(), input.getEmail(), input.getAvatarUrl(), input.getGender());
        var profile = directory.withPlatformDirectoryPartition(owner.subject(),
                () -> users.saveWithProfile(update, current.version(), patch));
        return converter.toPortalProfile(profile, owner.tenantId());
    }
}

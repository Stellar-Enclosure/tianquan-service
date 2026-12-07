package top.egon.cola.platform.tianquan.shoubing.admin.identity.repo;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.IdentityProfileDetailsVO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repository.IdentityUserRepository;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUser;

import java.util.List;
import java.util.Optional;

@Repository("mpIdentityUserDirectory")
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class MpIdentityUserDirectory implements IdentityUserDirectory {

    @Qualifier("identityUserRepository")
    private final IdentityUserRepository users;

    @Override
    public List<IdentityUser> list() {
        return users.listOrderedByNormalizedUsernameAndSubject();
    }

    @Override
    public Optional<IdentityProfileDetailsVO> findTenantProfileByMobile(String tenantId, String mobile) {
        return users.findTenantProfileByMobile(tenantId, mobile);
    }

    @Override
    public List<IdentityProfileDetailsVO> findTenantProfiles(String tenantId, List<String> subjects) {
        return users.findTenantProfiles(tenantId, subjects);
    }

    @Override
    public List<String> searchTenantSubjects(String tenantId, String query, String afterSubject, int limit) {
        return users.searchTenantSubjects(tenantId, query, afterSubject, limit);
    }
}

package top.egon.cola.platform.tianquan.shoubing.admin.identity.repo;

import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.IdentityProfileDetailsVO;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUser;

import java.util.List;
import java.util.Optional;

/**
 * 提供身份用户管理视角下的用户目录查询。
 *
 * <p>Provides identity-user directory queries for administration use cases.</p>
 */
public interface IdentityUserDirectory {

    List<IdentityUser> list();

    Optional<IdentityProfileDetailsVO> findTenantProfileByMobile(String tenantId, String mobile);

    List<IdentityProfileDetailsVO> findTenantProfiles(String tenantId, List<String> subjects);

    List<String> searchTenantSubjects(String tenantId, String query, String afterSubject, int limit);

}

package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;

import java.util.Map;

public interface AuthGateway {
    Map<String, Object> resolveTenantByHost(String host);
    Map<String, Object> login(String tenantCode, String requestHost, String username, String password, String channel, String platform, String ip);
    Map<String, Object> refresh(String refreshToken, String requestHost, String platform, String ip);
    void logoutTokens(String accessToken, String refreshToken);
    default void logout(String sessionKey) {
        logoutTokens(sessionKey, null);
    }
    ActorContext resolveByToken(String bearerToken);
    MePermissionsView loadMePermissions(ActorContext actor);
    MeDataScopeView loadMeDataScope(ActorContext actor, String appCode);
    Map<String, Object> loadAclPrincipals(ActorContext actor);
    default Map<String, Object> loadAclPrincipals(ActorContext actor, Long tenantId) {
        return loadAclPrincipals(actor);
    }
    Map<String, Object> loadDashboardOverview(ActorContext actor, String timeZone);
}

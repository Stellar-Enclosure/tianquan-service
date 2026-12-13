package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.domain.gateway.AuthGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;

import java.util.Map;

@Service
public class AuthApplicationService {

    private final AuthGateway authGateway;

    public AuthApplicationService(AuthGateway authGateway) {
        this.authGateway = authGateway;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> resolveTenantByHost(String host) {
        return authGateway.resolveTenantByHost(host);
    }

    @Transactional
    public Map<String, Object> login(String tenantCode, String requestHost, String username, String password,
                                     String channel, String platform, String ip) {
        return authGateway.login(tenantCode, requestHost, username, password, channel, platform, ip);
    }

    @Transactional
    public void logout(String sessionKey) {
        authGateway.logout(sessionKey);
    }

    @Transactional(readOnly = true)
    public ActorContext resolveByToken(String bearerToken) {
        return authGateway.resolveByToken(bearerToken);
    }

    @Transactional(readOnly = true)
    public MePermissionsView loadMePermissions(ActorContext actor) {
        return authGateway.loadMePermissions(actor);
    }

    @Transactional(readOnly = true)
    public MeDataScopeView loadMeDataScope(ActorContext actor, String appCode) {
        return authGateway.loadMeDataScope(actor, appCode);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> loadAclPrincipals(ActorContext actor) {
        return authGateway.loadAclPrincipals(actor);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> loadDashboardOverview(ActorContext actor, String timeZone) {
        return authGateway.loadDashboardOverview(actor, timeZone);
    }
}

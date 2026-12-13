package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.OAuthSecurityGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

@Service
public class OAuthSecurityApplicationService {

    private final OAuthSecurityGateway oauthSecurityGateway;

    public OAuthSecurityApplicationService(OAuthSecurityGateway oauthSecurityGateway) {
        this.oauthSecurityGateway = oauthSecurityGateway;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listClients(ActorContext actor, String clientId, String name, String clientType, String status) {
        return oauthSecurityGateway.listClients(actor, clientId, name, clientType, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageClients(
            ActorContext actor, String clientId, String name, String clientType, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(oauthSecurityGateway.listClients(actor, clientId, name, clientType, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createClient(ActorContext actor, Map<String, Object> body) {
        return oauthSecurityGateway.createClient(actor, body);
    }

    @Transactional
    public Map<String, Object> updateClient(ActorContext actor, long id, Map<String, Object> body) {
        return oauthSecurityGateway.updateClient(actor, id, body);
    }

    @Transactional
    public void updateClientStatus(ActorContext actor, long id, String status, String reason) {
        oauthSecurityGateway.updateClientStatus(actor, id, status, reason);
    }

    @Transactional
    public Map<String, Object> updateClientGrants(ActorContext actor, long id, List<String> serverCodes, String reason) {
        return oauthSecurityGateway.updateClientGrants(actor, id, serverCodes, reason);
    }

    @Transactional
    public Map<String, Object> rotateClientSecret(ActorContext actor, long id, String reason) {
        return oauthSecurityGateway.rotateClientSecret(actor, id, reason);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listResourceServers(ActorContext actor, String code, String name, String status) {
        return oauthSecurityGateway.listResourceServers(actor, code, name, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageResourceServers(
            ActorContext actor, String code, String name, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(oauthSecurityGateway.listResourceServers(actor, code, name, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createResourceServer(ActorContext actor, Map<String, Object> body) {
        return oauthSecurityGateway.createResourceServer(actor, body);
    }

    @Transactional
    public Map<String, Object> updateResourceServer(ActorContext actor, long id, Map<String, Object> body) {
        return oauthSecurityGateway.updateResourceServer(actor, id, body);
    }

    @Transactional
    public void deleteResourceServer(ActorContext actor, long id) {
        oauthSecurityGateway.deleteResourceServer(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSessions(ActorContext actor, String username, Long tenantId, String channel, String ip) {
        return oauthSecurityGateway.listSessions(actor, username, tenantId, channel, ip);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageSessions(
            ActorContext actor, String username, Long tenantId, String channel, String ip, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(oauthSecurityGateway.listSessions(actor, username, tenantId, channel, ip), pageQuery);
    }

    @Transactional
    public Map<String, Object> revokeSingleSession(ActorContext actor, long sessionId, String reason) {
        return oauthSecurityGateway.revokeSingleSession(actor, sessionId, reason);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listSigningKeys(ActorContext actor) {
        return oauthSecurityGateway.listSigningKeys(actor);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageSigningKeys(ActorContext actor, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(oauthSecurityGateway.listSigningKeys(actor), pageQuery);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> publicJwks() {
        return oauthSecurityGateway.publicJwks();
    }

    @Transactional
    public Map<String, Object> rotateSigningKey(ActorContext actor, String reason) {
        return oauthSecurityGateway.rotateSigningKey(actor, reason);
    }

    @Transactional
    public void revokeSigningKey(ActorContext actor, long id, String reason) {
        oauthSecurityGateway.revokeSigningKey(actor, id, reason);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> issueOAuth2Token(
            String grantType, String clientId, String clientSecret, String scope, String audience) {
        return oauthSecurityGateway.issueOAuth2Token(grantType, clientId, clientSecret, scope, audience);
    }
}

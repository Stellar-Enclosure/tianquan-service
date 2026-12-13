package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

public interface OAuthSecurityGateway {
    List<Map<String, Object>> listClients(ActorContext actor, String clientId, String name, String clientType, String status);
    Map<String, Object> createClient(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateClient(ActorContext actor, long id, Map<String, Object> body);
    void updateClientStatus(ActorContext actor, long id, String status, String reason);
    Map<String, Object> updateClientGrants(ActorContext actor, long id, List<String> serverCodes, String reason);
    Map<String, Object> rotateClientSecret(ActorContext actor, long id, String reason);

    List<Map<String, Object>> listResourceServers(ActorContext actor, String code, String name, String status);
    Map<String, Object> createResourceServer(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateResourceServer(ActorContext actor, long id, Map<String, Object> body);
    void deleteResourceServer(ActorContext actor, long id);

    List<Map<String, Object>> listSessions(ActorContext actor, String username, Long tenantId, String channel, String ip);
    Map<String, Object> revokeSingleSession(ActorContext actor, long sessionId, String reason);

    List<Map<String, Object>> listSigningKeys(ActorContext actor);
    Map<String, Object> publicJwks();
    Map<String, Object> rotateSigningKey(ActorContext actor, String reason);
    void revokeSigningKey(ActorContext actor, long id, String reason);
    Map<String, Object> issueOAuth2Token(String grantType, String clientId, String clientSecret, String scope, String audience);
}

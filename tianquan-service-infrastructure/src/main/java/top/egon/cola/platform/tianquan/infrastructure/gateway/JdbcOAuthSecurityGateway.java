package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.auth.starter.TianquanSessionStore;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanCompiledScopeVO;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeContext;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.OAuthSecurityGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.security.JwksKeyGenerator;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;
import top.egon.cola.platform.tianquan.infrastructure.security.TianquanJwtIssuerService;
import top.egon.cola.platform.tianquan.infrastructure.security.TianquanOAuth2ClientCredentialsService;

import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcOAuthSecurityGateway implements OAuthSecurityGateway {

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final OperationLogGateway opLog;
    private final TianquanJwtIssuerService jwtIssuer;
    private final TianquanOAuth2ClientCredentialsService oauth2ClientCredentials;
    private final TianquanSessionStore sessionStore;
    private final SecureRandom secureRandom = new SecureRandom();

    public JdbcOAuthSecurityGateway(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            OperationLogGateway opLog,
            TianquanJwtIssuerService jwtIssuer,
            TianquanOAuth2ClientCredentialsService oauth2ClientCredentials,
            TianquanSessionStore sessionStore
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.opLog = opLog;
        this.jwtIssuer = jwtIssuer;
        this.oauth2ClientCredentials = oauth2ClientCredentials;
        this.sessionStore = sessionStore;
    }

    @Override
    public List<Map<String, Object>> listClients(ActorContext actor, String clientId, String name, String clientType, String status) {
        Map<Long, List<Map<String, Object>>> grantsByClient = new HashMap<>();
        for (Map<String, Object> g : jdbc.queryForList("SELECT oauth_client_id, resource_server_code, scopes FROM tq_oauth_client_grant ORDER BY id")) {
            grantsByClient.computeIfAbsent(((Number) g.get("oauth_client_id")).longValue(), k -> new ArrayList<>())
                    .add(Map.of("serverCode", g.get("resource_server_code"), "scopes", json.parseStringList(g.get("scopes"))));
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT id, tenant_id, client_id, name, client_type, secret_version, grant_types, redirect_uris, scopes, access_token_ttl, status FROM tq_oauth_client WHERE deleted = FALSE ORDER BY id")) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!actor.superAdmin() && tid != 0L && tid != actor.tenantId()) continue;
            if (!matches(r.get("client_id"), clientId) || !matches(r.get("name"), name) || !matchesExact(r.get("client_type"), clientType) || !matchesExact(r.get("status"), status)) continue;
            long id = ((Number) r.get("id")).longValue();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id); m.put("tenantId", tid); m.put("clientId", r.get("client_id")); m.put("name", r.get("name"));
            m.put("clientType", r.get("client_type")); m.put("secretVersion", r.get("secret_version"));
            m.put("grantTypes", json.parseStringList(r.get("grant_types"))); m.put("redirectUris", r.get("redirect_uris"));
            m.put("scopes", r.get("scopes")); m.put("accessTokenTtl", r.get("access_token_ttl")); m.put("status", r.get("status"));
            m.put("resourceGrants", grantsByClient.getOrDefault(id, List.of()));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createClient(ActorContext actor, Map<String, Object> body) {
        String cid = requireText(body, "clientId", "Client ID 不能为空");
        String name = requireText(body, "name", "客户端名称不能为空");
        String clientType = strOrDefault(body.get("clientType"), "PUBLIC_PKCE");
        long tenantId = actor.superAdmin() ? 0L : actor.tenantId();
        List<String> grants = body.get("grantTypes") instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of("authorization_code", "refresh_token");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_oauth_client (tenant_id, client_id, name, client_type, grant_types, redirect_uris, scopes, access_token_ttl, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                tenantId, cid, name, clientType, json.toJson(grants, "[]"), str(body.get("redirectUris")),
                strOrDefault(body.get("scopes"), "openid profile email"), strOrDefault(body.get("accessTokenTtl"), "900s"), strOrDefault(body.get("status"), "ACTIVE"));
        opLog.record(actor, "OAUTH2", "tianquan", "OAUTH_CLIENT_CREATE", "SUCCESS", Map.of("id", id, "clientId", cid));
        return Map.of("id", id, "clientId", cid, "name", name);
    }

    @Override
    public Map<String, Object> updateClient(ActorContext actor, long id, Map<String, Object> body) {
        String name = requireText(body, "name", "客户端名称不能为空");
        List<String> grants = body.get("grantTypes") instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of("authorization_code", "refresh_token");
        jdbc.update("UPDATE tq_oauth_client SET name = ?, client_type = ?, grant_types = ?, redirect_uris = ?, scopes = ?, access_token_ttl = ?, status = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                name, strOrDefault(body.get("clientType"), "PUBLIC_PKCE"), json.toJson(grants, "[]"), str(body.get("redirectUris")),
                strOrDefault(body.get("scopes"), "openid profile email"), strOrDefault(body.get("accessTokenTtl"), "900s"), strOrDefault(body.get("status"), "ACTIVE"), id);
        opLog.record(actor, "OAUTH2", "tianquan", "OAUTH_CLIENT_UPDATE", "SUCCESS", Map.of("id", id, "name", name));
        return Map.of("id", id, "name", name);
    }

    @Override
    public void updateClientStatus(ActorContext actor, long id, String status, String reason) {
        jdbc.update("UPDATE tq_oauth_client SET status = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE", status, id);
        opLog.record(actor, "OAUTH2", "tianquan", "OAUTH_CLIENT_STATUS", "SUCCESS", Map.of("id", id, "status", status, "reason", str(reason)));
    }

    @Override
    public Map<String, Object> updateClientGrants(ActorContext actor, long id, List<String> serverCodes, String reason) {
        jdbc.update("DELETE FROM tq_oauth_client_grant WHERE oauth_client_id = ?", id);
        List<String> granted = new ArrayList<>();
        for (String sc : (serverCodes == null ? List.<String>of() : serverCodes)) {
            List<Map<String, Object>> rs = jdbc.queryForList("SELECT scopes FROM tq_oauth_resource_server WHERE deleted = FALSE AND code = ?", sc);
            if (rs.isEmpty()) continue;
            List<String> scopes = List.of(str(rs.getFirst().get("scopes")).split(",")).stream().map(String::trim).filter(s -> !s.isBlank()).toList();
            jdbc.update("INSERT INTO tq_oauth_client_grant (oauth_client_id, resource_server_code, scopes) VALUES (?, ?, ?)", id, sc, json.toJson(scopes, "[]"));
            granted.add(sc);
        }
        opLog.record(actor, "OAUTH2", "tianquan", "CLIENT_RESOURCE_GRANT", "SUCCESS", Map.of("oauthClientId", id, "grantedServers", granted, "reason", str(reason)));
        return Map.of("oauthClientId", id, "grantedServers", granted);
    }

    @Override
    public Map<String, Object> rotateClientSecret(ActorContext actor, long id, String reason) {
        byte[] raw = new byte[24];
        secureRandom.nextBytes(raw);
        String newSecret = "tq_sec_" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        jdbc.update("UPDATE tq_oauth_client SET secret_hash = ?, secret_version = secret_version + 1, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                TianquanOAuth2ClientCredentialsService.sha256V2Hash(newSecret), id);
        Integer ver = jdbc.queryForObject("SELECT secret_version FROM tq_oauth_client WHERE id = ?", Integer.class, id);
        opLog.record(actor, "OAUTH2", "tianquan", "CLIENT_SECRET_ROTATE", "SUCCESS", Map.of("oauthClientId", id, "secretVersion", ver, "reason", str(reason)));
        return Map.of("oauthClientId", id, "secretVersion", ver, "newSecretOnce", newSecret);
    }

    @Override
    public List<Map<String, Object>> listResourceServers(ActorContext actor, String code, String name, String status) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT id, code, name, audience, scopes, status, note FROM tq_oauth_resource_server WHERE deleted = FALSE ORDER BY id")) {
            if (!matches(r.get("code"), code) || !matches(r.get("name"), name) || !matchesExact(r.get("status"), status)) continue;
            out.add(Map.of("id", r.get("id"), "code", r.get("code"), "name", r.get("name"),
                    "audience", r.get("audience"), "scopes", r.get("scopes"), "status", r.get("status"), "note", r.get("note")));
        }
        return out;
    }

    @Override
    public Map<String, Object> createResourceServer(ActorContext actor, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "服务编码不能为空");
        String name = requireText(body, "name", "名称不能为空");
        String audience = requireText(body, "audience", "Audience 不能为空");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_oauth_resource_server (code, name, audience, scopes, status, note) VALUES (?, ?, ?, ?, ?, ?)",
                code, name, audience, str(body.get("scopes")), strOrDefault(body.get("status"), "ACTIVE"), str(body.get("note")));
        opLog.record(actor, "OAUTH2", "tianquan", "RESOURCE_SERVER_CREATE", "SUCCESS", Map.of("id", id, "code", code, "audience", audience));
        return Map.of("id", id, "code", code, "name", name, "audience", audience);
    }

    @Override
    public Map<String, Object> updateResourceServer(ActorContext actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String name = requireText(body, "name", "名称不能为空");
        String audience = requireText(body, "audience", "Audience 不能为空");
        jdbc.update("UPDATE tq_oauth_resource_server SET name = ?, audience = ?, scopes = ?, status = ?, note = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                name, audience, str(body.get("scopes")), strOrDefault(body.get("status"), "ACTIVE"), str(body.get("note")), id);
        opLog.record(actor, "OAUTH2", "tianquan", "RESOURCE_SERVER_UPDATE", "SUCCESS", Map.of("id", id, "audience", audience));
        return Map.of("id", id, "name", name, "audience", audience);
    }

    @Override
    public void deleteResourceServer(ActorContext actor, long id) {
        actor.requireSuperAdmin();
        jdbc.update("UPDATE tq_oauth_resource_server SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", id);
        opLog.record(actor, "OAUTH2", "tianquan", "RESOURCE_SERVER_DELETE", "SUCCESS", Map.of("id", id));
    }

    @Override
    public List<Map<String, Object>> listSessions(ActorContext actor, String username, Long tenantId, String channel, String ip) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT s.id, s.session_key, s.tenant_id, t.code AS tenant_code, s.user_id, s.staff_id, s.username, "
                        + "st.org_id, st.dept_id, s.channel, s.platform, s.client_id, s.client_name, s.ip_address, s.login_at, s.expires_at "
                        + "FROM tq_device_session s LEFT JOIN tq_tenant t ON t.id = s.tenant_id "
                        + "LEFT JOIN tq_staff st ON st.id = s.staff_id "
                        + "WHERE s.revoked = FALSE ORDER BY s.tenant_id, s.username, s.login_at DESC");
        TianquanCompiledScopeVO queryScope = TianquanDataScopeContext.currentQueryScope();
        Map<String, Integer> activeByUser = new HashMap<>();
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!actor.superAdmin() && tid != actor.tenantId()) continue;
            activeByUser.merge(tid + ":" + r.get("user_id"), 1, Integer::sum);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!actor.superAdmin() && tid != actor.tenantId()) continue;
            if (actor.superAdmin() && tenantId != null && tid != tenantId) continue;
            if (queryScope != null && !queryScope.matchesRow(
                    toLong(r.get("org_id")),
                    toLong(r.get("dept_id")),
                    toLong(r.get("user_id")),
                    str(r.get("username")),
                    actor.userId(),
                    TianquanDataScopeContext.currentSelfIdentifiers()
            )) continue;
            if (!matches(r.get("username"), username) || !matchesExact(r.get("channel"), channel) || !matches(r.get("ip_address"), ip)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id")); m.put("sessionKey", r.get("session_key")); m.put("tenantId", tid); m.put("tenantCode", r.get("tenant_code"));
            m.put("userId", r.get("user_id")); m.put("staffId", r.get("staff_id")); m.put("username", r.get("username"));
            m.put("channel", r.get("channel")); m.put("platform", r.get("platform")); m.put("clientId", r.get("client_id"));
            m.put("clientName", r.get("client_name")); m.put("ipAddress", r.get("ip_address")); m.put("loginAt", isoUtc(r.get("login_at")));
            m.put("expiresAt", isoUtc(r.get("expires_at"))); m.put("activeDevicesForUser", activeByUser.getOrDefault(tid + ":" + r.get("user_id"), 1));
            m.put("maxDevicesPerUser", JwksKeyGenerator.MAX_SESSIONS_PER_USER);
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> revokeSingleSession(ActorContext actor, long sessionId, String reason) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT s.id, s.session_key, s.tenant_id, s.user_id, s.username, s.channel, s.platform, st.org_id, st.dept_id "
                        + "FROM tq_device_session s LEFT JOIN tq_staff st ON st.id = s.staff_id WHERE s.id = ? AND s.revoked = FALSE", sessionId);
        if (rows.isEmpty()) throw TianquanBizException.badRequest("在线会话不存在或已下线: " + sessionId);
        Map<String, Object> target = rows.getFirst();
        long tid = ((Number) target.get("tenant_id")).longValue();
        long uid = ((Number) target.get("user_id")).longValue();
        if (!actor.superAdmin() && tid != actor.tenantId()) throw TianquanBizException.forbidden("无权下线其他租户的设备会话");
        TianquanDataScopeContext.assertWriteAllowed(toLong(target.get("org_id")), toLong(target.get("dept_id")), uid, str(target.get("username")));
        jdbc.update("UPDATE tq_device_session SET revoked = TRUE, revoked_at = CURRENT_TIMESTAMP WHERE id = ?", sessionId);
        String channel = str(target.get("channel"));
        String skey = str(target.get("session_key"));
        if (!skey.isEmpty()) {
            sessionStore.revokeBySessionId(tid, uid, skey);
        }
        if (!channel.isEmpty()) {
            sessionStore.revokeChannel(tid, uid, channel);
        }
        Integer remaining = jdbc.queryForObject("SELECT COUNT(*) FROM tq_device_session WHERE tenant_id = ? AND user_id = ? AND revoked = FALSE", Integer.class, tid, target.get("user_id"));
        opLog.record(actor, "SECURITY_SESSION", "tianquan", "SESSION_REVOKE_SINGLE_DEVICE", "SUCCESS",
                Map.of("sessionId", sessionId, "username", target.get("username"), "platform", target.get("platform"),
                        "remainingDevices", remaining == null ? 0 : remaining, "reason", str(reason)));
        return Map.of("revokedSessionId", sessionId, "username", target.get("username"), "platform", target.get("platform"), "remainingDevices", remaining == null ? 0 : remaining);
    }

    @Override
    public List<Map<String, Object>> listSigningKeys(ActorContext actor) {
        actor.requireSuperAdmin();
        return jwtIssuer.listSigningKeyMetadata();
    }

    @Override
    public Map<String, Object> publicJwks() {
        return jwtIssuer.publicJwks();
    }

    @Override
    public Map<String, Object> issueOAuth2Token(
            String grantType, String clientId, String clientSecret, String scope, String audience) {
        return oauth2ClientCredentials.issueToken(grantType, clientId, clientSecret, scope, audience);
    }

    @Override
    public Map<String, Object> rotateSigningKey(ActorContext actor, String reason) {
        actor.requireSuperAdmin();
        String kid = "stellar-rs256-" + LocalDate.now().format(DateTimeFormatter.BASIC_ISO_DATE) + "-" + (1000 + secureRandom.nextInt(9000));
        Map<String, Object> jwk = JwksKeyGenerator.generateRsaPublicJwk(kid);
        jdbc.update("UPDATE tq_signing_key SET key_status = 'VERIFY_ONLY' WHERE key_status = 'ACTIVE'");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_signing_key (kid, algorithm, key_use, key_status, public_jwk, created_at, expires_at) VALUES (?, 'RS256', 'sig', 'ACTIVE', ?, CURRENT_TIMESTAMP, ?)",
                kid, json.toJson(jwk, "{}"), Timestamp.from(Instant.now().plus(90, ChronoUnit.DAYS)));
        opLog.record(actor, "SECURITY_JWKS", "tianquan", "SIGNING_KEY_ROTATE", "SUCCESS", Map.of("newKeyId", id, "kid", kid, "reason", str(reason)));
        return Map.of("id", id, "kid", kid, "keyStatus", "ACTIVE", "publicJwk", jwk);
    }

    @Override
    public void revokeSigningKey(ActorContext actor, long id, String reason) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT kid, key_status FROM tq_signing_key WHERE id = ?", id);
        if (rows.isEmpty()) throw TianquanBizException.badRequest("签名密钥不存在: " + id);
        if ("ACTIVE".equals(rows.getFirst().get("key_status"))) throw TianquanBizException.conflict("不可直接吊销当前主签发密钥，请先执行密钥轮转");
        jdbc.update("UPDATE tq_signing_key SET key_status = 'REVOKED' WHERE id = ?", id);
        opLog.record(actor, "SECURITY_JWKS", "tianquan", "SIGNING_KEY_REVOKE", "SUCCESS", Map.of("id", id, "kid", rows.getFirst().get("kid"), "reason", str(reason)));
    }
}

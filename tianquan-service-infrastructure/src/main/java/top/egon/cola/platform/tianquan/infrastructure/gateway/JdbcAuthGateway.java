package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.AuthGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TenantGatewayRouteGateway;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.domain.security.JwksKeyGenerator;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.facade.MePermissionsView;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcAuthGateway implements AuthGateway {

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final OperationLogGateway opLog;
    private final TenantGatewayRouteGateway routeGateway;

    public JdbcAuthGateway(JdbcTemplate jdbc, TianquanJsonSupport json, OperationLogGateway opLog, TenantGatewayRouteGateway routeGateway) {
        this.jdbc = jdbc;
        this.json = json;
        this.opLog = opLog;
        this.routeGateway = routeGateway;
    }

    @Override
    public Map<String, Object> resolveTenantByHost(String host) {
        String normalized = normalizeHost(host);
        if (normalized.isEmpty()) {
            throw TianquanBizException.badRequest("缺少访问域名");
        }
        Map<String, Object> matched = findTenantRowByHost(normalized);
        if (matched == null) {
            throw TianquanBizException.notFound("当前域名未绑定租户: " + normalized);
        }
        if (!"ACTIVE".equals(matched.get("status"))) {
            throw TianquanBizException.forbidden("当前域名对应的租户已停用: " + matched.get("name"));
        }
        Map<String, Object> view = new LinkedHashMap<>();
        view.put("id", matched.get("id"));
        view.put("code", matched.get("code"));
        view.put("name", matched.get("name"));
        view.put("subdomain", matched.get("subdomain"));
        view.put("domain", matched.get("domain"));
        view.put("status", matched.get("status"));
        view.put("baseDomain", routeGateway.baseDomain());
        return view;
    }

    @Override
    public Map<String, Object> login(String tenantCode, String requestHost, String username, String password, String channel, String platform, String ip) {
        if (username == null || username.isBlank() || password == null || password.isBlank()) {
            throw TianquanBizException.badRequest("账号和密码不能为空");
        }
        String normalizedHost = normalizeHost(requestHost);
        Map<String, Object> hostTenant = normalizedHost.isEmpty() ? null : findTenantRowByHost(normalizedHost);

        String effTenantCode;
        if (hostTenant != null) {
            if (!"ACTIVE".equals(hostTenant.get("status"))) {
                throw TianquanBizException.forbidden("当前域名对应的租户已停用");
            }
            String hostCode = str(hostTenant.get("code"));
            if (tenantCode != null && !tenantCode.isBlank() && !hostCode.equalsIgnoreCase(tenantCode.trim())) {
                throw TianquanBizException.forbidden("当前访问域名仅允许登录租户 " + hostCode);
            }
            effTenantCode = hostCode;
        } else if (isLocalHost(normalizedHost)) {
            effTenantCode = (tenantCode == null || tenantCode.isBlank()) ? "control" : tenantCode.trim();
        } else {
            throw TianquanBizException.notFound("当前域名未绑定有效租户: " + normalizedHost);
        }

        List<Map<String, Object>> tenants = jdbc.queryForList(
                "SELECT id, code, name FROM tq_tenant WHERE deleted = FALSE AND status = 'ACTIVE' AND code = ?", effTenantCode);
        if (tenants.isEmpty()) throw TianquanBizException.badRequest("租户不存在或已停用: " + effTenantCode);
        long tenantId = ((Number) tenants.getFirst().get("id")).longValue();

        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT id, username, password_hash, real_name, status FROM tq_user WHERE deleted = FALSE AND username = ?", username.trim());
        if (users.isEmpty()) throw TianquanBizException.unauthorized("账号或密码错误");
        Map<String, Object> user = users.getFirst();
        if (!"ACTIVE".equals(user.get("status"))) throw TianquanBizException.forbidden("该账号已被停用");

        String stored = str(user.get("password_hash"));
        String expected = stored.startsWith("{noop}") ? stored.substring(6) : stored;
        if (!expected.equals(password)) throw TianquanBizException.unauthorized("账号或密码错误");

        long userId = ((Number) user.get("id")).longValue();
        List<Map<String, Object>> staffs = jdbc.queryForList(
                "SELECT id, org_id FROM tq_staff WHERE deleted = FALSE AND status = 'ACTIVE' AND tenant_id = ? AND user_id = ? ORDER BY id LIMIT 1",
                tenantId, userId);
        Long staffId = staffs.isEmpty() ? null : ((Number) staffs.getFirst().get("id")).longValue();
        Long orgId = staffs.isEmpty() ? null : toLong(staffs.getFirst().get("org_id"));

        // Multi-device cap (max 5 concurrent devices/user per tenant; evict oldest if exceeded)
        List<Map<String, Object>> activeSessions = jdbc.queryForList(
                "SELECT id FROM tq_device_session WHERE tenant_id = ? AND user_id = ? AND revoked = FALSE ORDER BY login_at ASC, id ASC",
                tenantId, userId);
        if (activeSessions.size() >= JwksKeyGenerator.MAX_SESSIONS_PER_USER) {
            int toEvict = activeSessions.size() - JwksKeyGenerator.MAX_SESSIONS_PER_USER + 1;
            for (int i = 0; i < toEvict; i++) {
                jdbc.update("UPDATE tq_device_session SET revoked = TRUE, revoked_at = CURRENT_TIMESTAMP WHERE id = ?", activeSessions.get(i).get("id"));
            }
        }

        String sessionKey = "tq_" + UUID.randomUUID().toString().replace("-", "");
        String effChannel = "APP".equalsIgnoreCase(channel) ? "APP" : "BROWSER";
        insertReturningId(jdbc,
                "INSERT INTO tq_device_session (session_key, tenant_id, user_id, staff_id, username, channel, platform, client_id, client_name, ip_address, login_at, expires_at, revoked) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, 'stellar-portal-public', '天权统一门户', ?, CURRENT_TIMESTAMP, ?, FALSE)",
                sessionKey, tenantId, userId, staffId, username.trim(), effChannel,
                strOrDefault(platform, "Web Browser"), strOrDefault(ip, "127.0.0.1"),
                Timestamp.from(Instant.now().plus(7, ChronoUnit.DAYS)));

        ActorContext actor = resolveByToken(sessionKey, effTenantCode);
        opLog.record(actor, "AUTH_LOGIN", "tianquan", "USER_LOGIN", "SUCCESS",
                Map.of("sessionKey", sessionKey, "channel", effChannel, "platform", strOrDefault(platform, "Web Browser")));

        return Map.of(
                "accessToken", sessionKey,
                "tokenType", "Bearer",
                "expiresIn", 604800,
                "tenantCode", effTenantCode,
                "me", loadMePermissions(actor)
        );
    }

    @Override
    public void logout(String sessionKey) {
        if (sessionKey == null || sessionKey.isBlank()) return;
        jdbc.update("UPDATE tq_device_session SET revoked = TRUE, revoked_at = CURRENT_TIMESTAMP WHERE session_key = ?", sessionKey.trim());
    }

    @Override
    public ActorContext resolveByToken(String bearerToken, String requestedTenantCode) {
        if (bearerToken == null || bearerToken.isBlank()) {
            return null;
        }
        List<Map<String, Object>> sessions = jdbc.queryForList(
                "SELECT s.tenant_id, t.code AS tenant_code, s.user_id, s.staff_id, s.username, st.org_id "
                        + "FROM tq_device_session s "
                        + "JOIN tq_tenant t ON t.id = s.tenant_id "
                        + "LEFT JOIN tq_staff st ON st.id = s.staff_id "
                        + "WHERE s.session_key = ? AND s.revoked = FALSE",
                bearerToken.trim());
        if (sessions.isEmpty()) return null;
        Map<String, Object> s = sessions.getFirst();
        long userId = ((Number) s.get("user_id")).longValue();
        long tenantId = ((Number) s.get("tenant_id")).longValue();
        String tenantCode = str(s.get("tenant_code"));

        Integer superCnt = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_staff st JOIN tq_staff_role sr ON sr.staff_id = st.id "
                        + "JOIN tq_role r ON r.id = sr.role_id "
                        + "WHERE st.user_id = ? AND st.deleted = FALSE AND r.deleted = FALSE AND (r.tenant_id = -1 OR r.code = 'SYSTEM_SUPER_ADMIN')",
                Integer.class, userId);
        boolean isSuper = superCnt != null && superCnt > 0;

        if (isSuper && requestedTenantCode != null && !requestedTenantCode.isBlank()) {
            List<Map<String, Object>> target = jdbc.queryForList(
                    "SELECT id, code FROM tq_tenant WHERE deleted = FALSE AND code = ?", requestedTenantCode.trim());
            if (!target.isEmpty()) {
                tenantId = ((Number) target.getFirst().get("id")).longValue();
                tenantCode = str(target.getFirst().get("code"));
            }
        }
        return new ActorContext(tenantId, tenantCode, isSuper, userId, toLong(s.get("staff_id")), toLong(s.get("org_id")), str(s.get("username")));
    }

    @Override
    public MePermissionsView loadMePermissions(ActorContext actor) {
        List<Map<String, Object>> tenants = jdbc.queryForList("SELECT subscribed_apps FROM tq_tenant WHERE id = ?", actor.tenantId());
        List<String> subscribedApps = tenants.isEmpty() ? List.of("tianquan") : json.parseStringList(tenants.getFirst().get("subscribed_apps"));

        String realName = actor.username();
        if (actor.userId() != null) {
            List<Map<String, Object>> u = jdbc.queryForList("SELECT real_name FROM tq_user WHERE id = ?", actor.userId());
            if (!u.isEmpty()) realName = str(u.getFirst().get("real_name"));
        }

        // Collect direct + RBAC3 inherited roles
        Set<Long> effectiveRoleIds = new LinkedHashSet<>();
        List<String> roleCodes = new ArrayList<>();
        List<String> roleNames = new ArrayList<>();
        if (actor.staffId() != null) {
            Map<Long, List<Long>> parentsMap = new HashMap<>();
            for (Map<String, Object> p : jdbc.queryForList("SELECT role_id, parent_role_id FROM tq_role_inheritance")) {
                parentsMap.computeIfAbsent(((Number) p.get("role_id")).longValue(), k -> new ArrayList<>()).add(((Number) p.get("parent_role_id")).longValue());
            }
            for (Map<String, Object> r : jdbc.queryForList(
                    "SELECT r.id, r.code, r.name FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id WHERE sr.staff_id = ? AND r.deleted = FALSE",
                    actor.staffId())) {
                long rid = ((Number) r.get("id")).longValue();
                roleCodes.add(str(r.get("code")));
                roleNames.add(str(r.get("name")));
                effectiveRoleIds.add(rid);
                effectiveRoleIds.addAll(RolePolicy.collectAncestors(rid, parentsMap));
            }
        }

        Set<Long> grantedMenuIds = new LinkedHashSet<>();
        Set<Long> grantedActionIds = new LinkedHashSet<>();
        for (Long rid : effectiveRoleIds) {
            for (Map<String, Object> mg : jdbc.queryForList("SELECT menu_id FROM tq_role_menu_grant WHERE role_id = ?", rid)) {
                grantedMenuIds.add(((Number) mg.get("menu_id")).longValue());
            }
            for (Map<String, Object> ag : jdbc.queryForList("SELECT action_id FROM tq_role_action_grant WHERE role_id = ?", rid)) {
                grantedActionIds.add(((Number) ag.get("action_id")).longValue());
            }
        }

        List<String> pageCodes = new ArrayList<>();
        List<Map<String, Object>> menus = new ArrayList<>();
        for (Map<String, Object> m : jdbc.queryForList(
                "SELECT id, app_code, group_name, code, name, route, super_only FROM tq_resource_menu WHERE deleted = FALSE AND app_code = 'tianquan' ORDER BY sort_order, id")) {
            long mid = ((Number) m.get("id")).longValue();
            if (!actor.superAdmin() && (!grantedMenuIds.contains(mid) || Boolean.TRUE.equals(m.get("super_only")))) continue;
            pageCodes.add(str(m.get("code")));
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", mid); item.put("group", m.get("group_name")); item.put("code", m.get("code"));
            item.put("name", m.get("name")); item.put("route", m.get("route")); item.put("superOnly", Boolean.TRUE.equals(m.get("super_only")));
            menus.add(item);
        }

        List<String> actionCodes = new ArrayList<>();
        for (Map<String, Object> a : jdbc.queryForList("SELECT id, code FROM tq_resource_action WHERE deleted = FALSE")) {
            if (actor.superAdmin() || grantedActionIds.contains(((Number) a.get("id")).longValue())) {
                actionCodes.add(str(a.get("code")));
            }
        }

        return new MePermissionsView(actor.tenantId(), actor.tenantCode(), actor.superAdmin(),
                actor.userId(), actor.staffId(), actor.username(), realName, subscribedApps, roleCodes, roleNames, pageCodes, actionCodes, menus);
    }

    private Map<String, Object> findTenantRowByHost(String normalizedHost) {
        List<Map<String, Object>> byDomain = jdbc.queryForList(
                "SELECT id, code, name, subdomain, domain, status FROM tq_tenant WHERE deleted = FALSE AND LOWER(domain) = ? LIMIT 1",
                normalizedHost);
        if (!byDomain.isEmpty()) {
            return byDomain.getFirst();
        }
        String suffix = "." + routeGateway.baseDomain();
        if (normalizedHost.endsWith(suffix) && normalizedHost.length() > suffix.length()) {
            String sub = normalizedHost.substring(0, normalizedHost.length() - suffix.length());
            List<Map<String, Object>> bySub = jdbc.queryForList(
                    "SELECT id, code, name, subdomain, domain, status FROM tq_tenant WHERE deleted = FALSE AND LOWER(subdomain) = ? LIMIT 1",
                    sub);
            if (!bySub.isEmpty()) {
                return bySub.getFirst();
            }
        }
        return null;
    }

    private String normalizeHost(String raw) {
        if (raw == null || raw.isBlank()) return "";
        String s = raw.trim().toLowerCase(java.util.Locale.ROOT);
        if (s.contains(",")) s = s.substring(0, s.indexOf(',')).trim();
        int colon = s.indexOf(':');
        return colon > 0 ? s.substring(0, colon) : s;
    }

    private boolean isLocalHost(String host) {
        return host.isEmpty()
                || "localhost".equals(host)
                || "127.0.0.1".equals(host)
                || "::1".equals(host)
                || "[::1]".equals(host)
                || host.endsWith(".svc.cluster.local");
    }
}

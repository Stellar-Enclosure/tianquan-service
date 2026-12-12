package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.AuthGateway;
import top.egon.cola.platform.tianquan.domain.gateway.LoginLogGateway;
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
    private final LoginLogGateway loginLog;
    private final JdbcPermissionEvaluator permissionEvaluator;

    public JdbcAuthGateway(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            OperationLogGateway opLog,
            TenantGatewayRouteGateway routeGateway,
            LoginLogGateway loginLog,
            JdbcPermissionEvaluator permissionEvaluator
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.opLog = opLog;
        this.routeGateway = routeGateway;
        this.loginLog = loginLog;
        this.permissionEvaluator = permissionEvaluator;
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
        String effChannel = "APP".equalsIgnoreCase(channel) ? "APP" : "BROWSER";
        String effPlatform = strOrDefault(platform, "Web Browser");
        String effIp = strOrDefault(ip, "127.0.0.1");

        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT id, username, password_hash, real_name, status FROM tq_user WHERE deleted = FALSE AND username = ?", username.trim());
        if (users.isEmpty()) {
            loginLog.record(tenantId, null, null, null, username.trim(), effChannel, effPlatform,
                    "stellar-portal-web", "星垣统一门户 (Portal)", effIp, "FAILED", "账号不存在或密码错误");
            throw TianquanBizException.unauthorized("账号或密码错误");
        }
        Map<String, Object> user = users.getFirst();
        long userId = ((Number) user.get("id")).longValue();
        List<Map<String, Object>> staffs = jdbc.queryForList(
                "SELECT id, org_id FROM tq_staff WHERE deleted = FALSE AND status = 'ACTIVE' AND tenant_id = ? AND user_id = ? ORDER BY id LIMIT 1",
                tenantId, userId);
        Long staffId = staffs.isEmpty() ? null : ((Number) staffs.getFirst().get("id")).longValue();
        Long orgId = staffs.isEmpty() ? null : toLong(staffs.getFirst().get("org_id"));

        if (!"ACTIVE".equals(user.get("status"))) {
            loginLog.record(tenantId, userId, staffId, orgId, username.trim(), effChannel, effPlatform,
                    "stellar-portal-web", "星垣统一门户 (Portal)", effIp, "FAILED", "该账号已被停用");
            throw TianquanBizException.forbidden("该账号已被停用");
        }

        String stored = str(user.get("password_hash"));
        String expected = stored.startsWith("{noop}") ? stored.substring(6) : stored;
        if (!expected.equals(password)) {
            loginLog.record(tenantId, userId, staffId, orgId, username.trim(), effChannel, effPlatform,
                    "stellar-portal-web", "星垣统一门户 (Portal)", effIp, "FAILED", "账号或密码错误");
            throw TianquanBizException.unauthorized("账号或密码错误");
        }

        boolean isSuper = isSuperAdminUser(userId);
        List<String> effectiveApps = loadEffectiveSubscribedApps(tenantId);
        if (!isSuper && !effectiveApps.contains("tianquan")) {
            loginLog.record(tenantId, userId, staffId, orgId, username.trim(), effChannel, effPlatform,
                    "stellar-portal-web", "星垣统一门户 (Portal)", effIp, "FAILED", "当前租户基础应用不在有效期内");
            throw TianquanBizException.forbidden("当前租户基础应用（天权）不在有效期内（尚未生效或已过期），请联系平台管理员");
        }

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
        insertReturningId(jdbc,
                "INSERT INTO tq_device_session (session_key, tenant_id, user_id, staff_id, username, channel, platform, client_id, client_name, ip_address, login_at, expires_at, revoked) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, 'stellar-portal-public', '天权统一门户', ?, CURRENT_TIMESTAMP, ?, FALSE)",
                sessionKey, tenantId, userId, staffId, username.trim(), effChannel,
                effPlatform, effIp,
                Timestamp.from(Instant.now().plus(7, ChronoUnit.DAYS)));

        ActorContext actor = resolveByToken(sessionKey);
        loginLog.record(tenantId, userId, staffId, orgId, username.trim(), effChannel, effPlatform,
                "stellar-portal-web", "星垣统一门户 (Portal)", effIp, "SUCCESS", "账号密码登录成功");
        opLog.record(actor, "AUTH_LOGIN", "tianquan", "USER_LOGIN", "SUCCESS",
                Map.of("sessionKey", sessionKey, "channel", effChannel, "platform", effPlatform));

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
    public ActorContext resolveByToken(String bearerToken) {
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

        boolean isSuper = isSuperAdminUser(userId);

        return new ActorContext(tenantId, tenantCode, isSuper, userId, toLong(s.get("staff_id")), toLong(s.get("org_id")), str(s.get("username")));
    }

    @Override
    public MePermissionsView loadMePermissions(ActorContext actor) {
        List<String> subscribedApps = loadEffectiveSubscribedApps(actor.tenantId());
        if (!actor.superAdmin() && !subscribedApps.contains("tianquan")) {
            throw TianquanBizException.forbidden("当前租户基础应用（天权）不在有效期内（尚未生效或已过期），请联系平台管理员");
        }
        Set<String> effectiveAppSet = new LinkedHashSet<>(subscribedApps);
        List<Map<String, Object>> subscribedAppCatalog = loadSubscribedAppCatalog(subscribedApps);

        String realName = actor.username();
        String lastLoginAt = null;
        if (actor.userId() != null) {
            List<Map<String, Object>> u = jdbc.queryForList("SELECT display_name, real_name FROM tq_user WHERE id = ?", actor.userId());
            if (!u.isEmpty()) {
                String dn = str(u.getFirst().get("display_name"));
                realName = dn.isEmpty() ? str(u.getFirst().get("real_name")) : dn;
            }
            List<Map<String, Object>> lastSess = jdbc.queryForList(
                    "SELECT login_at FROM tq_device_session WHERE tenant_id = ? AND user_id = ? ORDER BY login_at DESC LIMIT 1",
                    actor.tenantId(), actor.userId());
            if (!lastSess.isEmpty()) {
                lastLoginAt = isoUtc(lastSess.getFirst().get("login_at"));
            }
        }

        // Collect direct + RBAC3 inherited roles (including BASE_USER baseline)
        Set<Long> effectiveRoleIds = permissionEvaluator.collectEffectiveRoleIds(actor);
        List<String> roleCodes = new ArrayList<>();
        List<String> roleNames = new ArrayList<>();
        if (actor.staffId() != null) {
            for (Map<String, Object> r : jdbc.queryForList(
                    "SELECT r.id, r.code, r.name FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id "
                            + "WHERE sr.staff_id = ? AND r.deleted = FALSE AND r.status = 'ACTIVE'",
                    actor.staffId())) {
                roleCodes.add(str(r.get("code")));
                roleNames.add(str(r.get("name")));
            }
        }
        if (roleCodes.isEmpty() && !effectiveRoleIds.isEmpty()) {
            roleCodes.add(JdbcPermissionEvaluator.BASE_USER_ROLE_CODE);
            roleNames.add("基础用户");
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
            String code = str(m.get("code"));
            pageCodes.add(code);
            // Portal shell pages (portal.page.*) are guarded via pageCodes, not shown as Tianquan child menus
            if (code.startsWith("portal.")) continue;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", mid); item.put("group", m.get("group_name")); item.put("code", code);
            item.put("name", m.get("name")); item.put("route", m.get("route")); item.put("superOnly", Boolean.TRUE.equals(m.get("super_only")));
            menus.add(item);
        }

        List<String> actionCodes = new ArrayList<>();
        for (Map<String, Object> a : jdbc.queryForList(
                "SELECT a.id, a.code, m.app_code FROM tq_resource_action a JOIN tq_resource_menu m ON m.id = a.menu_id WHERE a.deleted = FALSE AND m.deleted = FALSE")) {
            long aid = ((Number) a.get("id")).longValue();
            if (actor.superAdmin() || (effectiveAppSet.contains(str(a.get("app_code"))) && grantedActionIds.contains(aid))) {
                actionCodes.add(str(a.get("code")));
            }
        }

        return new MePermissionsView(actor.tenantId(), actor.tenantCode(), actor.superAdmin(),
                actor.userId(), actor.staffId(), actor.username(), realName, lastLoginAt, subscribedApps, subscribedAppCatalog,
                roleCodes, roleNames, pageCodes, actionCodes, menus);
    }

    @Override
    public Map<String, Object> loadDashboardOverview(ActorContext actor, String timeZone) {
        permissionEvaluator.requireMenuPermission(actor, "portal.page.home", "当前账号无权访问门户首页");
        long tid = actor.tenantId();
        java.time.ZoneId zone = resolveZoneId(timeZone);
        List<String> subscribedApps = loadEffectiveSubscribedApps(tid);
        List<Map<String, Object>> appCatalog = loadSubscribedAppCatalog(subscribedApps);

        int orgCount = count("SELECT COUNT(*) FROM tq_org WHERE deleted = FALSE AND tenant_id = ?", tid);
        int deptCount = count("SELECT COUNT(*) FROM tq_dept WHERE deleted = FALSE AND tenant_id = ?", tid);
        int positionCount = count("SELECT COUNT(*) FROM tq_position WHERE deleted = FALSE AND tenant_id = ?", tid);
        int staffCount = count("SELECT COUNT(*) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ?", tid);
        int userCount = actor.superAdmin()
                ? count("SELECT COUNT(*) FROM tq_user WHERE deleted = FALSE")
                : count("SELECT COUNT(DISTINCT user_id) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ?", tid);
        int roleCount = actor.superAdmin()
                ? count("SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE")
                : count("SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE AND (tenant_id = 0 OR tenant_id = ?)", tid);
        int activeSessionCount = count("SELECT COUNT(*) FROM tq_device_session WHERE revoked = FALSE AND tenant_id = ?", tid);

        // Real 7-day operation log trend bucketed in the browser's local timezone
        java.time.LocalDate today = java.time.LocalDate.now(zone);
        Map<String, Integer> dailyMap = new LinkedHashMap<>();
        for (int i = 6; i >= 0; i--) {
            dailyMap.put(today.minusDays(i).toString(), 0);
        }
        Timestamp since = Timestamp.from(today.minusDays(6).atStartOfDay(zone).toInstant());
        for (Map<String, Object> row : jdbc.queryForList(
                "SELECT occurred_at FROM tq_operation_log WHERE tenant_id = ? AND occurred_at >= ?", tid, since)) {
            String iso = isoUtc(row.get("occurred_at"));
            if (iso != null) {
                try {
                    String day = Instant.parse(iso).atZone(zone).toLocalDate().toString();
                    if (dailyMap.containsKey(day)) {
                        dailyMap.put(day, dailyMap.get(day) + 1);
                    }
                } catch (Exception ignored) {
                    // ignore unparseable row
                }
            }
        }
        List<Map<String, Object>> opLogTrend = new ArrayList<>();
        for (Map.Entry<String, Integer> e : dailyMap.entrySet()) {
            opLogTrend.add(Map.of("date", e.getKey(), "count", e.getValue()));
        }
        int todayOpLogCount = dailyMap.getOrDefault(today.toString(), 0);

        // Real staff distribution by organization
        List<Map<String, Object>> orgStaffStats = new ArrayList<>();
        for (Map<String, Object> row : jdbc.queryForList(
                "SELECT o.name, COUNT(s.id) AS cnt FROM tq_org o "
                        + "LEFT JOIN tq_staff s ON s.org_id = o.id AND s.deleted = FALSE AND s.tenant_id = o.tenant_id "
                        + "WHERE o.deleted = FALSE AND o.tenant_id = ? GROUP BY o.id, o.name ORDER BY cnt DESC, o.id LIMIT 8",
                tid)) {
            orgStaffStats.add(Map.of(
                    "name", str(row.get("name")),
                    "count", ((Number) row.get("cnt")).intValue()
            ));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgCount", orgCount);
        out.put("deptCount", deptCount);
        out.put("positionCount", positionCount);
        out.put("staffCount", staffCount);
        out.put("userCount", userCount);
        out.put("roleCount", roleCount);
        out.put("activeSessionCount", activeSessionCount);
        out.put("subscribedAppCount", appCatalog.size());
        out.put("todayOpLogCount", todayOpLogCount);
        out.put("opLogTrend", opLogTrend);
        out.put("orgStaffStats", orgStaffStats);
        out.put("subscribedAppCatalog", appCatalog);
        return out;
    }

    private boolean isSuperAdminUser(long userId) {
        Integer superCnt = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_staff st JOIN tq_staff_role sr ON sr.staff_id = st.id "
                        + "JOIN tq_role r ON r.id = sr.role_id "
                        + "WHERE st.user_id = ? AND st.deleted = FALSE AND r.deleted = FALSE AND (r.tenant_id = -1 OR r.code = 'SYSTEM_SUPER_ADMIN')",
                Integer.class, userId);
        return superCnt != null && superCnt > 0;
    }

    private List<String> loadEffectiveSubscribedApps(long tenantId) {
        return jdbc.queryForList(
                "SELECT s.app_code FROM tq_tenant_app_subscription s "
                        + "LEFT JOIN tq_app a ON a.app_code = s.app_code "
                        + "WHERE s.tenant_id = ? "
                        + "AND s.effective_from <= CURRENT_TIMESTAMP "
                        + "AND (s.effective_to IS NULL OR s.effective_to >= CURRENT_TIMESTAMP) "
                        + "ORDER BY COALESCE(a.sort_order, 999), s.app_code",
                String.class, tenantId);
    }

    private List<Map<String, Object>> loadSubscribedAppCatalog(List<String> subscribedApps) {
        Set<String> allowed = new LinkedHashSet<>(subscribedApps);
        List<Map<String, Object>> list = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT app_code, app_name, domain_name, default_path FROM tq_app WHERE status = 'ACTIVE' ORDER BY sort_order, app_code")) {
            String code = str(r.get("app_code"));
            if (!allowed.contains(code)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("appCode", code);
            m.put("appName", str(r.get("app_name")));
            m.put("bizCode", strOrDefault(r.get("domain_name"), "ziwei"));
            m.put("defaultPath", str(r.get("default_path")));
            list.add(m);
        }
        return list;
    }

    private int count(String sql, Object... args) {
        Integer n = jdbc.queryForObject(sql, Integer.class, args);
        return n == null ? 0 : n;
    }

    private java.time.ZoneId resolveZoneId(String rawTz) {
        if (rawTz == null || rawTz.isBlank()) return java.time.ZoneOffset.UTC;
        try {
            return java.time.ZoneId.of(rawTz.trim());
        } catch (Exception e) {
            return java.time.ZoneOffset.UTC;
        }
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

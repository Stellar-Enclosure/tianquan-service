package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.AuthGateway;
import top.egon.cola.platform.tianquan.domain.gateway.LoginLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TenantGatewayRouteGateway;
import top.egon.cola.platform.tianquan.domain.rbac.DataScopePolicy;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.domain.security.JwksKeyGenerator;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;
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
    public MeDataScopeView loadMeDataScope(ActorContext actor, String appCode) {
        long tid = actor.tenantId();
        List<String> subscribedApps = loadEffectiveSubscribedApps(tid);
        Set<String> effectiveAppSet = new LinkedHashSet<>(subscribedApps);
        String targetApp = appCode == null ? "" : appCode.trim().toLowerCase(java.util.Locale.ROOT);

        String realName = actor.username();
        if (actor.userId() != null) {
            List<Map<String, Object>> u = jdbc.queryForList("SELECT display_name, real_name FROM tq_user WHERE id = ?", actor.userId());
            if (!u.isEmpty()) {
                String dn = str(u.getFirst().get("display_name"));
                realName = dn.isEmpty() ? str(u.getFirst().get("real_name")) : dn;
            }
        }

        Long orgId = null;
        Long deptId = null;
        Set<Long> extraDeptIds = new LinkedHashSet<>();
        List<Map<String, Object>> staffRows = actor.staffId() != null
                ? jdbc.queryForList("SELECT id, org_id, dept_id, extra_dept_ids FROM tq_staff WHERE id = ? AND deleted = FALSE", actor.staffId())
                : (actor.userId() != null
                ? jdbc.queryForList("SELECT id, org_id, dept_id, extra_dept_ids FROM tq_staff WHERE tenant_id = ? AND user_id = ? AND deleted = FALSE ORDER BY id LIMIT 1", tid, actor.userId())
                : List.of());
        if (!staffRows.isEmpty()) {
            Map<String, Object> sr = staffRows.getFirst();
            if (sr.get("org_id") instanceof Number n) orgId = n.longValue();
            if (sr.get("dept_id") instanceof Number n) deptId = n.longValue();
            for (Long ed : json.parseLongList(sr.get("extra_dept_ids"))) {
                if (ed != null && ed > 0) extraDeptIds.add(ed);
            }
        }

        // Load tenant org & dept trees for hierarchy expansion
        Map<Long, Long> orgParent = new HashMap<>();
        Map<Long, List<Long>> orgChildren = new HashMap<>();
        Map<Long, List<Long>> orgsByRegion = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, parent_id, region_id FROM tq_org WHERE tenant_id = ? AND deleted = FALSE", tid)) {
            long oid = ((Number) r.get("id")).longValue();
            if (r.get("parent_id") instanceof Number pn) {
                long pid = pn.longValue();
                orgParent.put(oid, pid);
                orgChildren.computeIfAbsent(pid, k -> new ArrayList<>()).add(oid);
            }
            if (r.get("region_id") instanceof Number rn) {
                orgsByRegion.computeIfAbsent(rn.longValue(), k -> new ArrayList<>()).add(oid);
            }
        }
        Map<Long, Long> deptParent = new HashMap<>();
        Map<Long, List<Long>> deptChildren = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, parent_id FROM tq_dept WHERE tenant_id = ? AND deleted = FALSE", tid)) {
            long did = ((Number) r.get("id")).longValue();
            if (r.get("parent_id") instanceof Number pn) {
                long pid = pn.longValue();
                deptParent.put(did, pid);
                deptChildren.computeIfAbsent(pid, k -> new ArrayList<>()).add(did);
            }
        }

        List<Long> ancestorOrgIds = collectAncestors(orgId, orgParent);
        Set<Long> ancestorDeptSet = new LinkedHashSet<>(collectAncestors(deptId, deptParent));
        for (Long ed : extraDeptIds) {
            ancestorDeptSet.addAll(collectAncestors(ed, deptParent));
        }

        Set<Long> effectiveRoleIds = permissionEvaluator.collectEffectiveRoleIds(actor);
        List<String> roleCodes = new ArrayList<>();
        if (actor.staffId() != null) {
            for (Map<String, Object> r : jdbc.queryForList(
                    "SELECT r.code FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id WHERE sr.staff_id = ? AND r.deleted = FALSE AND r.status = 'ACTIVE'",
                    actor.staffId())) {
                roleCodes.add(str(r.get("code")));
            }
        }
        if (roleCodes.isEmpty() && !effectiveRoleIds.isEmpty()) {
            roleCodes.add(JdbcPermissionEvaluator.BASE_USER_ROLE_CODE);
        }

        // Load menu & action grants across effective roles
        Map<Long, List<Map<String, Object>>> menuGrantsByMenuId = new HashMap<>();
        Map<Long, List<Map<String, Object>>> actionGrantsByActionId = new HashMap<>();
        for (Long rid : effectiveRoleIds) {
            for (Map<String, Object> mg : jdbc.queryForList("SELECT menu_id, data_scope, scope_targets FROM tq_role_menu_grant WHERE role_id = ?", rid)) {
                menuGrantsByMenuId.computeIfAbsent(((Number) mg.get("menu_id")).longValue(), k -> new ArrayList<>()).add(mg);
            }
            for (Map<String, Object> ag : jdbc.queryForList("SELECT action_id, data_scope, scope_targets FROM tq_role_action_grant WHERE role_id = ?", rid)) {
                actionGrantsByActionId.computeIfAbsent(((Number) ag.get("action_id")).longValue(), k -> new ArrayList<>()).add(ag);
            }
        }

        List<String> pageCodes = new ArrayList<>();
        Map<String, MeDataScopeView.CompiledScope> menuScopes = new LinkedHashMap<>();
        Map<Long, MeDataScopeView.CompiledScope> menuScopesById = new HashMap<>();
        for (Map<String, Object> m : jdbc.queryForList(
                "SELECT id, app_code, code, super_only FROM tq_resource_menu WHERE deleted = FALSE ORDER BY sort_order, id")) {
            String mApp = str(m.get("app_code"));
            if (!targetApp.isEmpty() && !targetApp.equals(mApp)) continue;
            if (!actor.superAdmin() && !effectiveAppSet.contains(mApp)) continue;
            long mid = ((Number) m.get("id")).longValue();
            String code = str(m.get("code"));
            if (actor.superAdmin()) {
                pageCodes.add(code);
                var allScope = new MeDataScopeView.CompiledScope("ALL", true, false, List.of(), List.of());
                menuScopes.put(code, allScope);
                menuScopesById.put(mid, allScope);
                continue;
            }
            if (Boolean.TRUE.equals(m.get("super_only"))) continue;
            List<Map<String, Object>> grants = menuGrantsByMenuId.get(mid);
            if (grants == null || grants.isEmpty()) continue;
            pageCodes.add(code);
            MeDataScopeView.CompiledScope compiled = compileGrants(grants, null, orgId, deptId, extraDeptIds, orgChildren, deptChildren, orgsByRegion);
            menuScopes.put(code, compiled);
            menuScopesById.put(mid, compiled);
        }

        List<String> actionCodes = new ArrayList<>();
        Map<String, MeDataScopeView.CompiledScope> actionScopes = new LinkedHashMap<>();
        for (Map<String, Object> a : jdbc.queryForList(
                "SELECT a.id, a.menu_id, a.code, m.app_code FROM tq_resource_action a JOIN tq_resource_menu m ON m.id = a.menu_id WHERE a.deleted = FALSE AND m.deleted = FALSE ORDER BY a.id")) {
            String aApp = str(a.get("app_code"));
            if (!targetApp.isEmpty() && !targetApp.equals(aApp)) continue;
            if (!actor.superAdmin() && !effectiveAppSet.contains(aApp)) continue;
            long aid = ((Number) a.get("id")).longValue();
            long mid = ((Number) a.get("menu_id")).longValue();
            String code = str(a.get("code"));
            if (actor.superAdmin()) {
                actionCodes.add(code);
                actionScopes.put(code, new MeDataScopeView.CompiledScope("ALL", true, false, List.of(), List.of()));
                continue;
            }
            List<Map<String, Object>> grants = actionGrantsByActionId.get(aid);
            if (grants == null || grants.isEmpty()) continue;
            actionCodes.add(code);
            MeDataScopeView.CompiledScope parentScope = menuScopesById.get(mid);
            actionScopes.put(code, compileGrants(grants, parentScope, orgId, deptId, extraDeptIds, orgChildren, deptChildren, orgsByRegion));
        }

        return new MeDataScopeView(
                tid, actor.tenantCode(), actor.superAdmin(),
                actor.userId(), actor.staffId(), actor.username(), realName,
                orgId, deptId, new ArrayList<>(extraDeptIds),
                ancestorOrgIds, new ArrayList<>(ancestorDeptSet),
                roleCodes, subscribedApps, pageCodes, actionCodes,
                menuScopes, actionScopes);
    }

    @Override
    public Map<String, Object> loadAclPrincipals(ActorContext actor) {
        long tid = actor.tenantId();
        List<Map<String, Object>> orgs = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, parent_id, code, name FROM tq_org WHERE tenant_id = ? AND deleted = FALSE AND status = 'ACTIVE' ORDER BY id", tid)) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", ((Number) r.get("id")).longValue());
            item.put("parentId", r.get("parent_id") instanceof Number n ? n.longValue() : null);
            item.put("code", str(r.get("code")));
            item.put("name", str(r.get("name")));
            orgs.add(item);
        }
        List<Map<String, Object>> depts = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, org_id, parent_id, code, name FROM tq_dept WHERE tenant_id = ? AND deleted = FALSE AND status = 'ACTIVE' ORDER BY id", tid)) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", ((Number) r.get("id")).longValue());
            item.put("orgId", r.get("org_id") instanceof Number n ? n.longValue() : null);
            item.put("parentId", r.get("parent_id") instanceof Number n ? n.longValue() : null);
            item.put("code", str(r.get("code")));
            item.put("name", str(r.get("name")));
            depts.add(item);
        }
        List<Map<String, Object>> roles = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT id, code, name, app_code FROM tq_role WHERE deleted = FALSE AND status = 'ACTIVE' AND (tenant_id = ? OR (tenant_id = 0 AND is_platform_admin = FALSE)) ORDER BY id", tid)) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", ((Number) r.get("id")).longValue());
            item.put("code", str(r.get("code")));
            item.put("name", str(r.get("name")));
            item.put("appCode", str(r.get("app_code")));
            roles.add(item);
        }
        List<Map<String, Object>> users = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT u.id AS user_id, u.username, COALESCE(NULLIF(u.display_name, ''), u.real_name) AS real_name, s.org_id, s.dept_id "
                        + "FROM tq_staff s JOIN tq_user u ON u.id = s.user_id "
                        + "WHERE s.tenant_id = ? AND s.deleted = FALSE AND u.deleted = FALSE AND u.status = 'ACTIVE' ORDER BY u.id", tid)) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("userId", ((Number) r.get("user_id")).longValue());
            item.put("username", str(r.get("username")));
            item.put("realName", str(r.get("real_name")));
            item.put("orgId", r.get("org_id") instanceof Number n ? n.longValue() : null);
            item.put("deptId", r.get("dept_id") instanceof Number n ? n.longValue() : null);
            users.add(item);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("orgs", orgs);
        out.put("depts", depts);
        out.put("roles", roles);
        out.put("users", users);
        return out;
    }

    private MeDataScopeView.CompiledScope compileGrants(
            List<Map<String, Object>> grants,
            MeDataScopeView.CompiledScope parentScope,
            Long orgId,
            Long deptId,
            Set<Long> extraDeptIds,
            Map<Long, List<Long>> orgChildren,
            Map<Long, List<Long>> deptChildren,
            Map<Long, List<Long>> orgsByRegion) {
        boolean isAll = false;
        Set<Long> allowedOrgs = new LinkedHashSet<>();
        Set<Long> allowedDepts = new LinkedHashSet<>();
        String widest = "SELF";
        int widestRank = 0;

        for (Map<String, Object> g : grants) {
            String rawScope = strOrDefault(g.get("data_scope"), parentScope != null ? "FOLLOW_PAGE" : "SELF");
            if ("FOLLOW_PAGE".equals(rawScope) && parentScope != null) {
                if (parentScope.all()) {
                    isAll = true;
                    widest = "ALL";
                    widestRank = 100;
                } else {
                    allowedOrgs.addAll(parentScope.orgIds());
                    allowedDepts.addAll(parentScope.deptIds());
                    int pr = scopeRank(parentScope.scope());
                    if (pr > widestRank) {
                        widestRank = pr;
                        widest = parentScope.scope();
                    }
                }
                continue;
            }
            String effectiveScope = rawScope;
            if (parentScope != null && !parentScope.all() && !DataScopePolicy.isScopeWithin(effectiveScope, parentScope.scope())) {
                effectiveScope = parentScope.scope();
            }
            int r = scopeRank(effectiveScope);
            if (r > widestRank) {
                widestRank = r;
                widest = effectiveScope;
            }
            switch (effectiveScope) {
                case "ALL" -> isAll = true;
                case "ORG_AND_SUB" -> {
                    if (orgId != null) allowedOrgs.addAll(collectDescendants(orgId, orgChildren));
                }
                case "ORG" -> {
                    if (orgId != null) allowedOrgs.add(orgId);
                }
                case "DEPT_AND_SUB" -> {
                    if (deptId != null) allowedDepts.addAll(collectDescendants(deptId, deptChildren));
                    for (Long ed : extraDeptIds) allowedDepts.addAll(collectDescendants(ed, deptChildren));
                }
                case "DEPT" -> {
                    if (deptId != null) allowedDepts.add(deptId);
                    allowedDepts.addAll(extraDeptIds);
                }
                case "REGION" -> {
                    for (Map<String, Object> t : json.parseMapList(g.get("scope_targets"))) {
                        Long rid = extractTargetId(t);
                        if (rid != null) allowedOrgs.addAll(orgsByRegion.getOrDefault(rid, List.of()));
                    }
                }
                case "CUSTOM" -> {
                    for (Map<String, Object> t : json.parseMapList(g.get("scope_targets"))) {
                        String type = str(t.get("type")).toUpperCase(java.util.Locale.ROOT);
                        Long targetId = extractTargetId(t);
                        if (targetId == null) continue;
                        if ("DEPT".equals(type)) allowedDepts.add(targetId);
                        else if ("DEPT_AND_SUB".equals(type)) allowedDepts.addAll(collectDescendants(targetId, deptChildren));
                        else if ("ORG_AND_SUB".equals(type)) allowedOrgs.addAll(collectDescendants(targetId, orgChildren));
                        else allowedOrgs.add(targetId);
                    }
                }
                default -> { /* SELF */ }
            }
        }
        if (isAll) {
            return new MeDataScopeView.CompiledScope("ALL", true, false, List.of(), List.of());
        }
        boolean selfOnly = allowedOrgs.isEmpty() && allowedDepts.isEmpty();
        return new MeDataScopeView.CompiledScope(widest, false, selfOnly, new ArrayList<>(allowedOrgs), new ArrayList<>(allowedDepts));
    }

    private static int scopeRank(String scope) {
        return switch (scope == null ? "SELF" : scope) {
            case "ALL" -> 100;
            case "ORG_AND_SUB" -> 80;
            case "ORG" -> 70;
            case "REGION" -> 65;
            case "DEPT_AND_SUB" -> 60;
            case "DEPT" -> 50;
            case "CUSTOM" -> 40;
            default -> 10;
        };
    }

    private static Long extractTargetId(Map<String, Object> t) {
        Object v = t.get("id");
        if (v == null) v = t.get("targetId");
        if (v == null) v = t.get("orgId");
        if (v == null) v = t.get("regionId");
        if (v instanceof Number n) return n.longValue();
        if (v != null) {
            try { return Long.parseLong(String.valueOf(v).trim()); } catch (NumberFormatException ignored) { return null; }
        }
        return null;
    }

    private static List<Long> collectAncestors(Long startId, Map<Long, Long> parentMap) {
        if (startId == null) return List.of();
        Set<Long> visited = new LinkedHashSet<>();
        Long cur = startId;
        while (cur != null && visited.add(cur)) {
            cur = parentMap.get(cur);
        }
        return new ArrayList<>(visited);
    }

    private static List<Long> collectDescendants(Long startId, Map<Long, List<Long>> childrenMap) {
        if (startId == null) return List.of();
        Set<Long> visited = new LinkedHashSet<>();
        java.util.ArrayDeque<Long> q = new java.util.ArrayDeque<>();
        visited.add(startId);
        q.add(startId);
        while (!q.isEmpty()) {
            Long cur = q.poll();
            for (Long child : childrenMap.getOrDefault(cur, List.of())) {
                if (visited.add(child)) q.add(child);
            }
        }
        return new ArrayList<>(visited);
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

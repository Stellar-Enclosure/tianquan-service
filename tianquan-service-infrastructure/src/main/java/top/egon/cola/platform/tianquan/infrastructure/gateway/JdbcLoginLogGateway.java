package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeContext;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeSqlHelper;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.LoginLogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.isoUtc;
import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.str;
import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.strOrDefault;

@Repository
public class JdbcLoginLogGateway implements LoginLogGateway {

    private final JdbcTemplate jdbc;
    private final JdbcPermissionEvaluator permissionEvaluator;
    private final TransactionTemplate requiresNewTx;

    public JdbcLoginLogGateway(
            JdbcTemplate jdbc,
            JdbcPermissionEvaluator permissionEvaluator,
            PlatformTransactionManager txManager
    ) {
        this.jdbc = jdbc;
        this.permissionEvaluator = permissionEvaluator;
        this.requiresNewTx = new TransactionTemplate(txManager);
        this.requiresNewTx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Override
    public void record(
            long tenantId,
            Long userId,
            Long staffId,
            Long orgId,
            String username,
            String channel,
            String platform,
            String clientId,
            String clientName,
            String ipAddress,
            String result,
            String message
    ) {
        // Persist in an independent transaction so FAILED login attempts survive outer rollback
        Long deptId = resolveStaffDeptId(staffId);
        requiresNewTx.executeWithoutResult(status -> jdbc.update(
                "INSERT INTO tq_login_log (tenant_id, user_id, staff_id, org_id, dept_id, username, channel, platform, client_id, client_name, ip_address, result, message) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                tenantId,
                userId,
                staffId,
                orgId,
                deptId,
                truncate(str(username), 128),
                truncate(strOrDefault(channel, "BROWSER"), 32),
                truncate(strOrDefault(platform, "Web Browser"), 128),
                truncate(strOrDefault(clientId, "stellar-portal-web"), 128),
                truncate(strOrDefault(clientName, "星垣统一门户 (Portal)"), 128),
                truncate(strOrDefault(ipAddress, "127.0.0.1"), 64),
                truncate(strOrDefault(result, "SUCCESS"), 32),
                truncate(str(message), 255)
        ));
    }

    private Long resolveStaffDeptId(Long staffId) {
        if (staffId == null || staffId <= 0L) {
            return null;
        }
        List<Long> rows = jdbc.queryForList("SELECT dept_id FROM tq_staff WHERE id = ?", Long.class, staffId);
        return rows.isEmpty() ? null : rows.getFirst();
    }

    @Override
    public TianquanPageData<Map<String, Object>> queryMyPage(
            ActorContext actor,
            String result,
            String keyword,
            TianquanPageQuery pageQuery
    ) {
        if (!permissionEvaluator.hasActionPermission(actor, "portal:profile:loginLogs")
                && !permissionEvaluator.hasMenuPermission(actor, "portal.page.profile")) {
            throw TianquanBizException.forbidden("当前账号无权查看本人登录日志");
        }
        if (actor.userId() == null) {
            return TianquanPageData.of(List.of(), 0L, pageQuery);
        }

        StringBuilder where = new StringBuilder("FROM tq_login_log l WHERE (l.user_id = ? OR (l.user_id IS NULL AND LOWER(l.username) = LOWER(?))) ");
        List<Object> params = new ArrayList<>();
        params.add(actor.userId());
        params.add(actor.username());

        if (result != null && !result.isBlank()) {
            where.append("AND l.result = ? ");
            params.add(result.trim().toUpperCase(java.util.Locale.ROOT));
        }
        if (keyword != null && !keyword.isBlank()) {
            String like = "%" + keyword.trim().toLowerCase(java.util.Locale.ROOT) + "%";
            where.append("AND (LOWER(l.ip_address) LIKE ? OR LOWER(l.platform) LIKE ? OR LOWER(l.client_name) LIKE ? OR LOWER(l.message) LIKE ?) ");
            params.add(like);
            params.add(like);
            params.add(like);
            params.add(like);
        }

        Long totalObj = jdbc.queryForObject("SELECT COUNT(*) " + where, Long.class, params.toArray());
        long total = totalObj == null ? 0L : totalObj;

        List<Object> pageParams = new ArrayList<>(params);
        pageParams.add(pageQuery.pageSize());
        pageParams.add(pageQuery.offset());

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT l.id, l.channel, l.platform, l.client_name, l.ip_address, l.result, l.message, l.login_at "
                        + where
                        + "ORDER BY l.login_at DESC, l.id DESC LIMIT ? OFFSET ?",
                pageParams.toArray()
        );
        List<Map<String, Object>> out = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("channel", r.get("channel"));
            item.put("platform", r.get("platform"));
            item.put("clientName", r.get("client_name"));
            item.put("ipAddress", r.get("ip_address"));
            item.put("result", r.get("result"));
            item.put("message", r.get("message"));
            item.put("loginAt", isoUtc(r.get("login_at")));
            out.add(item);
        }
        return TianquanPageData.of(out, total, pageQuery);
    }

    @Override
    public TianquanPageData<Map<String, Object>> queryAdminPage(
            ActorContext actor,
            String username,
            String channel,
            String result,
            String ipAddress,
            String keyword,
            TianquanPageQuery pageQuery
    ) {
        String scope = permissionEvaluator.resolveWidestMenuScope(actor, "tianquan.page.security.loginLogs");
        if (scope == null) {
            throw TianquanBizException.forbidden("当前账号无权查看登录日志");
        }

        StringBuilder where = new StringBuilder("FROM tq_login_log l WHERE 1=1 ");
        List<Object> params = new ArrayList<>();

        if (!actor.superAdmin()) {
            where.append("AND l.tenant_id = ? ");
            params.add(actor.tenantId());
        }
        // Apply compiled RBAC3 data scope (prefer active AOP compiled context covering ALL 8 scope levels)
        if (TianquanDataScopeContext.currentQueryScope() != null) {
            TianquanDataScopeSqlHelper.appendReadPredicate(
                    where,
                    params,
                    TianquanDataScopeSqlHelper.SqlColumns.custom("l.org_id", "l.dept_id", "l.user_id", null)
            );
        } else if ("SELF".equals(scope)) {
            where.append("AND l.user_id = ? ");
            params.add(actor.userId());
        } else if (("ORG".equals(scope) || "ORG_AND_SUB".equals(scope)) && actor.orgId() != null) {
            where.append("AND l.org_id = ? ");
            params.add(actor.orgId());
        }

        if (username != null && !username.isBlank()) {
            where.append("AND LOWER(l.username) LIKE ? ");
            params.add("%" + username.trim().toLowerCase(java.util.Locale.ROOT) + "%");
        }
        if (channel != null && !channel.isBlank()) {
            where.append("AND l.channel = ? ");
            params.add(channel.trim().toUpperCase(java.util.Locale.ROOT));
        }
        if (result != null && !result.isBlank()) {
            where.append("AND l.result = ? ");
            params.add(result.trim().toUpperCase(java.util.Locale.ROOT));
        }
        if (ipAddress != null && !ipAddress.isBlank()) {
            where.append("AND LOWER(l.ip_address) LIKE ? ");
            params.add("%" + ipAddress.trim().toLowerCase(java.util.Locale.ROOT) + "%");
        }
        if (keyword != null && !keyword.isBlank()) {
            String like = "%" + keyword.trim().toLowerCase(java.util.Locale.ROOT) + "%";
            where.append("AND (LOWER(l.username) LIKE ? OR LOWER(l.platform) LIKE ? OR LOWER(l.client_name) LIKE ? OR LOWER(l.message) LIKE ?) ");
            params.add(like);
            params.add(like);
            params.add(like);
            params.add(like);
        }

        Long totalObj = jdbc.queryForObject("SELECT COUNT(*) " + where, Long.class, params.toArray());
        long total = totalObj == null ? 0L : totalObj;

        List<Object> pageParams = new ArrayList<>(params);
        pageParams.add(pageQuery.pageSize());
        pageParams.add(pageQuery.offset());

        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT l.id, l.tenant_id, l.user_id, l.staff_id, l.org_id, "
                        + "l.username, l.channel, l.platform, l.client_id, l.client_name, "
                        + "l.ip_address, l.result, l.message, l.login_at "
                        + where
                        + "ORDER BY l.login_at DESC, l.id DESC LIMIT ? OFFSET ?",
                pageParams.toArray()
        );
        Map<Long, String> tenantCodeById = new java.util.HashMap<>();
        for (Map<String, Object> t : jdbc.queryForList("SELECT id, code FROM tq_tenant")) {
            tenantCodeById.put(((Number) t.get("id")).longValue(), t.get("code") == null ? null : t.get("code").toString());
        }
        Map<Long, String> userDisplayById = new java.util.HashMap<>();
        for (Map<String, Object> u : jdbc.queryForList("SELECT id, display_name, real_name FROM tq_user")) {
            String dn = u.get("display_name") == null ? "" : u.get("display_name").toString().trim();
            String rn = u.get("real_name") == null ? "" : u.get("real_name").toString().trim();
            String picked = !dn.isEmpty() ? dn : (!rn.isEmpty() ? rn : null);
            if (picked != null) {
                userDisplayById.put(((Number) u.get("id")).longValue(), picked);
            }
        }
        Map<String, String> orgNameByTenantAndId = new java.util.HashMap<>();
        List<Map<String, Object>> out = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            Long rowTid = r.get("tenant_id") instanceof Number n ? n.longValue() : null;
            Long rowUid = r.get("user_id") instanceof Number n ? n.longValue() : null;
            Long rowOid = r.get("org_id") instanceof Number n ? n.longValue() : null;
            String orgName = null;
            if (rowTid != null && rowTid > 0 && rowOid != null && rowOid > 0) {
                String key = rowTid + ":" + rowOid;
                if (!orgNameByTenantAndId.containsKey(key)) {
                    List<String> names = jdbc.queryForList("SELECT name FROM tq_org WHERE tenant_id = ? AND id = ?", String.class, rowTid, rowOid);
                    orgNameByTenantAndId.put(key, names.isEmpty() ? null : names.getFirst());
                }
                orgName = orgNameByTenantAndId.get(key);
            }
            String uname = r.get("username") == null ? "" : r.get("username").toString();
            String displayName = (rowUid != null && userDisplayById.containsKey(rowUid)) ? userDisplayById.get(rowUid) : uname;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("tenantId", rowTid);
            item.put("tenantCode", rowTid == null ? null : tenantCodeById.get(rowTid));
            item.put("userId", rowUid);
            item.put("staffId", r.get("staff_id"));
            item.put("orgId", rowOid);
            item.put("orgName", orgName);
            item.put("username", r.get("username"));
            item.put("displayName", displayName);
            item.put("channel", r.get("channel"));
            item.put("platform", r.get("platform"));
            item.put("clientId", r.get("client_id"));
            item.put("clientName", r.get("client_name"));
            item.put("ipAddress", r.get("ip_address"));
            item.put("result", r.get("result"));
            item.put("message", r.get("message"));
            item.put("loginAt", isoUtc(r.get("login_at")));
            out.add(item);
        }
        return TianquanPageData.of(out, total, pageQuery);
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max);
    }
}

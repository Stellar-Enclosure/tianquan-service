package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanCompiledScopeVO;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeContext;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeSqlHelper;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Repository
public class JdbcOperationLogGateway implements OperationLogGateway {

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;

    public JdbcOperationLogGateway(JdbcTemplate jdbc, TianquanJsonSupport json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    @Override
    public void record(ActorContext actor, String biz, String appCode, String action, String result, Map<String, Object> summary) {
        Long deptId = resolveActorDeptId(actor);
        jdbc.update(
                "INSERT INTO tq_operation_log (biz, tenant_id, app_code, staff_id, org_id, dept_id, action, result, summary) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                biz,
                actor.tenantId(),
                appCode == null || appCode.isBlank() ? "tianquan" : appCode,
                actor.staffId(),
                actor.orgId(),
                deptId,
                action,
                result == null || result.isBlank() ? "SUCCESS" : result,
                json.toJson(summary == null ? Map.of() : summary, "{}")
        );
    }

    private Long resolveActorDeptId(ActorContext actor) {
        Long ctxDept = TianquanDataScopeContext.currentDeptId();
        if (ctxDept != null && ctxDept > 0L) {
            return ctxDept;
        }
        if (actor.staffId() != null && actor.staffId() > 0L) {
            List<Long> rows = jdbc.queryForList("SELECT dept_id FROM tq_staff WHERE id = ?", Long.class, actor.staffId());
            if (!rows.isEmpty()) {
                return rows.getFirst();
            }
        }
        return null;
    }

    @Override
    public List<Map<String, Object>> query(
            ActorContext actor, String biz, Long tenantId, String appCode,
            Long staffId, Long orgId, String action, String result, String summaryQuery
    ) {
        return queryPage(
                actor, biz, tenantId, appCode, staffId, orgId, action, result, summaryQuery,
                TianquanPageQuery.of(1, 200)
        ).records();
    }

    @Override
    public TianquanPageData<Map<String, Object>> queryPage(
            ActorContext actor, String biz, Long tenantId, String appCode,
            Long staffId, Long orgId, String action, String result, String summaryQuery,
            TianquanPageQuery pageQuery
    ) {
        StringBuilder where = new StringBuilder("FROM tq_operation_log l WHERE 1=1 ");
        List<Object> params = new ArrayList<>();
        if (!actor.superAdmin()) {
            where.append("AND l.tenant_id = ? ");
            params.add(actor.tenantId());
        } else if (tenantId != null) {
            where.append("AND l.tenant_id = ? ");
            params.add(tenantId);
        }
        appendOpLogDataScope(actor, where, params);
        if (biz != null && !biz.isBlank()) {
            where.append("AND l.biz = ? ");
            params.add(biz.trim());
        }
        if (appCode != null && !appCode.isBlank()) {
            where.append("AND l.app_code = ? ");
            params.add(appCode.trim());
        }
        if (staffId != null) {
            where.append("AND l.staff_id = ? ");
            params.add(staffId);
        }
        if (orgId != null) {
            where.append("AND l.org_id = ? ");
            params.add(orgId);
        }
        if (action != null && !action.isBlank()) {
            where.append("AND LOWER(l.action) LIKE ? ");
            params.add("%" + action.trim().toLowerCase() + "%");
        }
        if (result != null && !result.isBlank()) {
            where.append("AND l.result = ? ");
            params.add(result.trim());
        }
        if (summaryQuery != null && !summaryQuery.isBlank()) {
            where.append("AND LOWER(CAST(l.summary AS VARCHAR)) LIKE ? ");
            params.add("%" + summaryQuery.trim().toLowerCase() + "%");
        }

        Long totalObj = jdbc.queryForObject("SELECT COUNT(*) " + where, Long.class, params.toArray());
        long total = totalObj == null ? 0L : totalObj;

        List<Object> pageParams = new ArrayList<>(params);
        pageParams.add(pageQuery.pageSize());
        pageParams.add(pageQuery.offset());

        String selectSql = "SELECT l.id, l.occurred_at, l.biz, l.tenant_id, l.app_code, "
                + "l.staff_id, l.org_id, l.action, l.result, l.summary "
                + where
                + "ORDER BY l.occurred_at DESC, l.id DESC LIMIT ? OFFSET ?";

        List<Map<String, Object>> rows = jdbc.queryForList(selectSql, pageParams.toArray());
        Map<Long, String> tenantCodeById = new java.util.HashMap<>();
        for (Map<String, Object> t : jdbc.queryForList("SELECT id, code FROM tq_tenant")) {
            tenantCodeById.put(((Number) t.get("id")).longValue(), t.get("code") == null ? null : t.get("code").toString());
        }
        Map<Long, String> staffNameById = new java.util.HashMap<>();
        for (Map<String, Object> s : jdbc.queryForList("SELECT id, name FROM tq_staff")) {
            staffNameById.put(((Number) s.get("id")).longValue(), s.get("name") == null ? null : s.get("name").toString());
        }
        Map<String, String> orgNameByTenantAndId = new java.util.HashMap<>();
        List<Map<String, Object>> out = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            Long rowTid = r.get("tenant_id") instanceof Number n ? n.longValue() : null;
            Long rowSid = r.get("staff_id") instanceof Number n ? n.longValue() : null;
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
            String rawSummary = json.extractRawJson(r.get("summary"), "{}");
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("timestamp", JdbcSupport.isoUtc(r.get("occurred_at")));
            item.put("biz", r.get("biz"));
            item.put("tenantId", rowTid);
            item.put("tenantCode", rowTid == null ? null : tenantCodeById.get(rowTid));
            item.put("appCode", r.get("app_code"));
            item.put("staffId", rowSid);
            item.put("staffName", rowSid == null ? null : staffNameById.get(rowSid));
            item.put("orgId", rowOid);
            item.put("orgName", orgName);
            item.put("action", r.get("action"));
            item.put("result", r.get("result"));
            item.put("summary", json.parseMap(rawSummary));
            out.add(item);
        }
        return TianquanPageData.of(out, total, pageQuery);
    }

    private void appendOpLogDataScope(ActorContext actor, StringBuilder where, List<Object> params) {
        TianquanCompiledScopeVO scope = TianquanDataScopeContext.currentQueryScope();
        if (scope == null || scope.all()) {
            return;
        }
        if (scope.deny()) {
            where.append("AND 1 = 0 ");
            return;
        }
        List<String> branches = new ArrayList<>(3);
        if (!scope.selfOnly()) {
            if (!scope.orgIds().isEmpty()) {
                StringBuilder in = new StringBuilder("l.org_id IN (");
                for (int i = 0; i < scope.orgIds().size(); i++) {
                    if (i > 0) in.append(", ");
                    in.append("?");
                    params.add(scope.orgIds().get(i));
                }
                in.append(")");
                branches.add(in.toString());
            }
            if (!scope.deptIds().isEmpty()) {
                StringBuilder in = new StringBuilder("l.dept_id IN (");
                for (int i = 0; i < scope.deptIds().size(); i++) {
                    if (i > 0) in.append(", ");
                    in.append("?");
                    params.add(scope.deptIds().get(i));
                }
                in.append(")");
                branches.add(in.toString());
            }
        }
        if (actor.staffId() != null && actor.staffId() > 0L) {
            branches.add("l.staff_id = ?");
            params.add(actor.staffId());
        }
        if (branches.isEmpty()) {
            where.append("AND 1 = 0 ");
            return;
        }
        where.append("AND (").append(String.join(" OR ", branches)).append(") ");
    }
}

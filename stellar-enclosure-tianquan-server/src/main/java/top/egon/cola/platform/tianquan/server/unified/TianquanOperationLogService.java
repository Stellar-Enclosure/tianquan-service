package top.egon.cola.platform.tianquan.server.unified;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Operation log service backed by PostgreSQL {@code JSON} {@code summary} column.
 */
@Service
public class TianquanOperationLogService {

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;

    public TianquanOperationLogService(JdbcTemplate jdbc, TianquanJsonSupport json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    public void record(
            TianquanRequestContext.Actor actor,
            String biz,
            String appCode,
            String action,
            String result,
            Map<String, Object> summary
    ) {
        jdbc.update(
                "INSERT INTO tq_operation_log (biz, tenant_id, app_code, staff_id, org_id, action, result, summary) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                biz,
                actor.tenantId(),
                appCode == null || appCode.isBlank() ? "tianquan" : appCode,
                actor.staffId(),
                actor.orgId(),
                action,
                result == null || result.isBlank() ? "SUCCESS" : result,
                json.toJson(summary == null ? Map.of() : summary, "{}")
        );
    }

    public List<Map<String, Object>> query(
            TianquanRequestContext.Actor actor,
            String biz,
            Long tenantId,
            String appCode,
            Long staffId,
            Long orgId,
            String action,
            String result,
            String summaryQuery
    ) {
        StringBuilder sql = new StringBuilder(
                "SELECT l.id, l.occurred_at, l.biz, l.tenant_id, t.code AS tenant_code, l.app_code, "
                        + "l.staff_id, s.name AS staff_name, l.org_id, o.name AS org_name, "
                        + "l.action, l.result, l.summary "
                        + "FROM tq_operation_log l "
                        + "LEFT JOIN tq_tenant t ON t.id = l.tenant_id "
                        + "LEFT JOIN tq_staff s ON s.id = l.staff_id "
                        + "LEFT JOIN tq_org o ON o.id = l.org_id WHERE 1=1 "
        );
        List<Object> params = new ArrayList<>();
        if (!actor.superAdmin()) {
            sql.append("AND l.tenant_id = ? ");
            params.add(actor.tenantId());
        } else if (tenantId != null) {
            sql.append("AND l.tenant_id = ? ");
            params.add(tenantId);
        }
        if (biz != null && !biz.isBlank()) {
            sql.append("AND l.biz = ? ");
            params.add(biz.trim());
        }
        if (appCode != null && !appCode.isBlank()) {
            sql.append("AND l.app_code = ? ");
            params.add(appCode.trim());
        }
        if (staffId != null) {
            sql.append("AND l.staff_id = ? ");
            params.add(staffId);
        }
        if (orgId != null) {
            sql.append("AND l.org_id = ? ");
            params.add(orgId);
        }
        if (action != null && !action.isBlank()) {
            sql.append("AND LOWER(l.action) LIKE ? ");
            params.add("%" + action.trim().toLowerCase() + "%");
        }
        if (result != null && !result.isBlank()) {
            sql.append("AND l.result = ? ");
            params.add(result.trim());
        }
        sql.append("ORDER BY l.occurred_at DESC, l.id DESC LIMIT 200");

        List<Map<String, Object>> rows = jdbc.queryForList(sql.toString(), params.toArray());
        String sq = summaryQuery == null ? "" : summaryQuery.trim().toLowerCase();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            String rawSummary = json.extractRawJson(r.get("summary"), "{}");
            if (!sq.isEmpty() && !rawSummary.toLowerCase().contains(sq)) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("timestamp", r.get("occurred_at"));
            item.put("biz", r.get("biz"));
            item.put("tenantId", r.get("tenant_id"));
            item.put("tenantCode", r.get("tenant_code"));
            item.put("appCode", r.get("app_code"));
            item.put("staffId", r.get("staff_id"));
            item.put("staffName", r.get("staff_name"));
            item.put("orgId", r.get("org_id"));
            item.put("orgName", r.get("org_name"));
            item.put("action", r.get("action"));
            item.put("result", r.get("result"));
            item.put("summary", json.parseMap(rawSummary));
            out.add(item);
        }
        return out;
    }
}

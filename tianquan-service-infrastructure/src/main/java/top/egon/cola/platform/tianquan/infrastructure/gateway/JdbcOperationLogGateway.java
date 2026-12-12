package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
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
        StringBuilder where = new StringBuilder("FROM tq_operation_log l "
                + "LEFT JOIN tq_tenant t ON t.id = l.tenant_id "
                + "LEFT JOIN tq_staff s ON s.id = l.staff_id "
                + "LEFT JOIN tq_org o ON o.id = l.org_id WHERE 1=1 ");
        List<Object> params = new ArrayList<>();
        if (!actor.superAdmin()) {
            where.append("AND l.tenant_id = ? ");
            params.add(actor.tenantId());
        } else if (tenantId != null) {
            where.append("AND l.tenant_id = ? ");
            params.add(tenantId);
        }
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

        String selectSql = "SELECT l.id, l.occurred_at, l.biz, l.tenant_id, t.code AS tenant_code, l.app_code, "
                + "l.staff_id, s.name AS staff_name, l.org_id, o.name AS org_name, "
                + "l.action, l.result, l.summary "
                + where
                + "ORDER BY l.occurred_at DESC, l.id DESC LIMIT ? OFFSET ?";

        List<Map<String, Object>> rows = jdbc.queryForList(selectSql, pageParams.toArray());
        List<Map<String, Object>> out = new ArrayList<>(rows.size());
        for (Map<String, Object> r : rows) {
            String rawSummary = json.extractRawJson(r.get("summary"), "{}");
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", r.get("id"));
            item.put("timestamp", JdbcSupport.isoUtc(r.get("occurred_at")));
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
        return TianquanPageData.of(out, total, pageQuery);
    }
}

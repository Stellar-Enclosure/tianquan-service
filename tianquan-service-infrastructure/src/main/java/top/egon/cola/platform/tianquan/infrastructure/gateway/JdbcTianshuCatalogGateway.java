package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TianshuCatalogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Syncs real business domains (ddc_biz_t0) and registered applications (ddc_app_t0)
 * from Tianshu so Tianquan never relies on fabricated mock business applications.
 */
@Repository
public class JdbcTianshuCatalogGateway implements TianshuCatalogGateway {

    private static final Logger log = LoggerFactory.getLogger(JdbcTianshuCatalogGateway.class);
    private static final Set<String> RETIRED_APPS = Set.of("tianquan-jianshen", "tianquan-shoubing", "tenant-ingress");
    private static final Set<String> TIANSHI_APPS = Set.of("zongren", "bodu", "liesi");
    private static final Map<String, String> FRIENDLY_NAMES = Map.ofEntries(
            Map.entry("tianquan", "天权 · 身份与权限治理"),
            Map.entry("tianshu",  "天枢 · 元数据与智能体配置"),
            Map.entry("yuheng",   "玉衡 · API 网关"),
            Map.entry("yaoguang", "瑶光 · 知识库与 Wiki"),
            Map.entry("tianji",   "天机 · 流程编排"),
            Map.entry("tianxuan", "天璇 · 云原生运维与运行治理"),
            Map.entry("chuanshe", "传舍 · 统一消息与通知中心"),
            Map.entry("zongren",  "宗人 · C 端用户与认证中心"),
            Map.entry("bodu",     "帛度 · 会员与权益配额中心"),
            Map.entry("liesi",    "列肆 · 活动与营销中心")
    );

    private final JdbcTemplate jdbc;
    private final OperationLogGateway opLog;
    private final String tianshuDbUrl;
    private final String tianshuDbUser;
    private final String tianshuDbPassword;

    public JdbcTianshuCatalogGateway(
            JdbcTemplate jdbc,
            OperationLogGateway opLog,
            @Value("${tianquan.tianshu.db-url:}") String tianshuDbUrl,
            @Value("${tianquan.tianshu.db-username:}") String tianshuDbUser,
            @Value("${tianquan.tianshu.db-password:}") String tianshuDbPassword
    ) {
        this.jdbc = jdbc;
        this.opLog = opLog;
        this.tianshuDbUrl = tianshuDbUrl;
        this.tianshuDbUser = tianshuDbUser;
        this.tianshuDbPassword = tianshuDbPassword;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void syncOnStartup() {
        if (tianshuDbUrl == null || tianshuDbUrl.isBlank()) return;
        try {
            Map<String, Object> summary = doSync();
            log.info("Synced real apps/domains from Tianshu on startup: {}", summary);
        } catch (Exception e) {
            log.warn("Tianshu startup sync skipped ({}): {}", tianshuDbUrl, e.getMessage());
        }
    }

    @Override
    public Map<String, Object> syncFromTianshu(ActorContext actor) {
        actor.requireSuperAdmin();
        Map<String, Object> summary = doSync();
        opLog.record(actor, "CATALOG_SYNC", "tianquan", "SYNC_FROM_TIANSHU", "SUCCESS", summary);
        return summary;
    }

    private Map<String, Object> doSync() {
        if (tianshuDbUrl == null || tianshuDbUrl.isBlank()) {
            List<Map<String, Object>> current = jdbc.queryForList("SELECT app_code, app_name, domain_name FROM tq_app ORDER BY sort_order, app_code");
            return Map.of("source", "local_seeded", "syncedCount", current.size(), "apps", current);
        }
        List<Map<String, Object>> synced = new ArrayList<>();
        Set<String> seenApps = new java.util.LinkedHashSet<>();
        int sort = 10;
        String[] urls = tianshuDbUrl.split(",");
        try {
            for (String rawUrl : urls) {
                String url = rawUrl == null ? "" : rawUrl.trim();
                if (url.isEmpty()) continue;
                try (Connection conn = DriverManager.getConnection(url, tianshuDbUser, tianshuDbPassword)) {
                    for (int shardIdx = 0; shardIdx < 32; shardIdx++) {
                        String appTable = "ddc_app_t" + shardIdx;
                        String bizTable = "ddc_biz_t" + shardIdx;
                        boolean exists = false;
                        try (PreparedStatement check = conn.prepareStatement("SELECT to_regclass(?) IS NOT NULL")) {
                            check.setString(1, "public." + appTable);
                            try (ResultSet crs = check.executeQuery()) {
                                exists = crs.next() && crs.getBoolean(1);
                            }
                        }
                        if (!exists) continue;
                        try (PreparedStatement ps = conn.prepareStatement(
                                "SELECT a.app_code, a.app_name, COALESCE(NULLIF(a.biz_code, ''), NULLIF(b.biz_code, ''), 'ziwei') AS domain_name "
                                        + "FROM " + appTable + " a "
                                        + "LEFT JOIN " + bizTable + " b ON b.tenant_id = a.tenant_id AND b.biz_code = a.biz_code AND b.deleted_at IS NULL "
                                        + "WHERE a.deleted_at IS NULL AND a.enabled = TRUE ORDER BY a.id");
                             ResultSet rs = ps.executeQuery()) {
                            while (rs.next()) {
                                String appCode = rs.getString("app_code");
                                if (appCode == null || appCode.isBlank() || RETIRED_APPS.contains(appCode.toLowerCase())) {
                                    continue;
                                }
                                if (!seenApps.add(appCode)) {
                                    continue;
                                }
                                String rawName = rs.getString("app_name");
                                String appName = FRIENDLY_NAMES.getOrDefault(appCode, (rawName == null || rawName.isBlank()) ? appCode : rawName);
                                String domainName = rs.getString("domain_name");
                                if (TIANSHI_APPS.contains(appCode) && (domainName == null || domainName.isBlank() || "ziwei".equalsIgnoreCase(domainName))) {
                                    domainName = "tianshi";
                                }
                                int updated = jdbc.update(
                                        "UPDATE tq_app SET app_name = ?, domain_name = ?, status = 'ACTIVE' WHERE app_code = ?",
                                        appName, domainName, appCode);
                                if (updated == 0) {
                                    String defaultPath = "tianshu".equals(appCode) ? "/si/agents" : ("/" + appCode);
                                    jdbc.update(
                                            "INSERT INTO tq_app (app_code, app_name, domain_name, default_path, status, sort_order) VALUES (?, ?, ?, ?, 'ACTIVE', ?)",
                                            appCode, appName, domainName, defaultPath, sort);
                                }
                                Integer rsCnt = jdbc.queryForObject(
                                        "SELECT COUNT(*) FROM tq_oauth_resource_server WHERE code = ? AND deleted = FALSE",
                                        Integer.class, appCode);
                                if (rsCnt == null || rsCnt == 0) {
                                    jdbc.update(
                                            "INSERT INTO tq_oauth_resource_server (code, name, audience, scopes, status, note) VALUES (?, ?, ?, ?, 'ACTIVE', '自动同步自天枢应用目录')",
                                            appCode, appName + " API", "https://control.stellar.k8s.internal.egon.top/" + appCode + "/api", appCode + ":read, " + appCode + ":write");
                                }
                                Map<String, Object> item = new LinkedHashMap<>();
                                item.put("appCode", appCode);
                                item.put("appName", appName);
                                item.put("domainName", domainName);
                                synced.add(item);
                                sort += 10;
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("同步天枢应用与业务域失败: " + e.getMessage(), e);
        }
        return Map.of("source", "tianshu", "syncedCount", synced.size(), "apps", synced);
    }
}

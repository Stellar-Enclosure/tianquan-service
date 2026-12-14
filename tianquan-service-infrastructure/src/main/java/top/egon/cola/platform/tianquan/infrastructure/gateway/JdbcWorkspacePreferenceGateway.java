package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.WorkspacePreferenceGateway;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcWorkspacePreferenceGateway implements WorkspacePreferenceGateway {

    private static final int MAX_FAVORITES_PER_USER = 12;
    private static final int MAX_RECENTS_PER_USER = 12;

    private final JdbcTemplate jdbc;

    public JdbcWorkspacePreferenceGateway(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Map<String, Object> loadWorkspace(ActorContext actor) {
        Set<String> effectiveApps = loadEffectiveSubscribedApps(actor.tenantId());
        Set<Long> grantedMenuIds = loadEffectiveGrantedMenuIds(actor);

        List<Map<String, Object>> menuRows = jdbc.queryForList(
                "SELECT id, app_code, group_name, code, name, route, super_only "
                        + "FROM tq_resource_menu WHERE deleted = FALSE ORDER BY sort_order, id");

        Map<String, Boolean> hasExplicitAppGrant = new HashMap<>();
        for (Map<String, Object> m : menuRows) {
            long mid = ((Number) m.get("id")).longValue();
            if (grantedMenuIds.contains(mid)) {
                hasExplicitAppGrant.put(str(m.get("app_code")), true);
            }
        }

        Map<String, List<Map<String, Object>>> pagesByApp = new LinkedHashMap<>();
        for (Map<String, Object> m : menuRows) {
            String appCode = str(m.get("app_code"));
            if (!effectiveApps.contains(appCode)) continue;
            String code = str(m.get("code"));
            if (code.startsWith("portal.")) continue;
            String route = str(m.get("route"));
            if (route.isEmpty() || route.contains(":")) continue;
            boolean superOnly = Boolean.TRUE.equals(m.get("super_only"));
            if (!actor.superAdmin() && superOnly) continue;

            long mid = ((Number) m.get("id")).longValue();
            if (!actor.superAdmin()) {
                boolean mustMatchGrant = "tianquan".equals(appCode) || Boolean.TRUE.equals(hasExplicitAppGrant.get(appCode));
                if (mustMatchGrant && !grantedMenuIds.contains(mid)) continue;
            }

            Map<String, Object> p = new LinkedHashMap<>();
            p.put("pageCode", str(m.get("code")));
            p.put("title", str(m.get("name")));
            p.put("groupLabel", str(m.get("group_name")));
            p.put("route", route);
            p.put("pageUrl", "/xingyuan/" + appCode + route);
            pagesByApp.computeIfAbsent(appCode, k -> new ArrayList<>()).add(p);
        }

        List<Map<String, Object>> apps = new ArrayList<>();
        for (Map<String, Object> a : jdbc.queryForList(
                "SELECT app_code, app_name, domain_name, default_path FROM tq_app WHERE status = 'ACTIVE' ORDER BY sort_order, app_code")) {
            String appCode = str(a.get("app_code"));
            if (!effectiveApps.contains(appCode)) continue;
            Map<String, Object> appItem = new LinkedHashMap<>();
            appItem.put("appCode", appCode);
            appItem.put("appName", str(a.get("app_name")));
            appItem.put("bizCode", strOrDefault(a.get("domain_name"), "ziwei"));
            appItem.put("defaultPath", str(a.get("default_path")));
            appItem.put("pages", pagesByApp.getOrDefault(appCode, List.of()));
            apps.add(appItem);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("apps", apps);
        out.put("favorites", listFavorites(actor, effectiveApps));
        out.put("recents", listRecents(actor, effectiveApps));
        return out;
    }

    @Override
    public List<Map<String, Object>> addFavorite(ActorContext actor, Map<String, Object> body) {
        long userId = requireUserId(actor);
        String pageUrl = normalizePageUrl(requireText(body, "pageUrl", "收藏页面路径不能为空"));
        String appCode = resolveAppCode(str(body.get("appCode")), pageUrl);
        String pageTitle = requireText(body, "pageTitle", "收藏页面标题不能为空");
        String pageCode = str(body.get("pageCode"));
        String groupLabel = str(body.get("groupLabel"));

        int updated = jdbc.update(
                "UPDATE tq_user_page_star SET app_code = ?, page_code = ?, page_title = ?, group_label = ? "
                        + "WHERE tenant_id = ? AND user_id = ? AND page_url = ?",
                appCode, pageCode, pageTitle, groupLabel, actor.tenantId(), userId, pageUrl);
        if (updated == 0) {
            Integer maxSort = jdbc.queryForObject(
                    "SELECT COALESCE(MAX(sort_order), 0) FROM tq_user_page_star WHERE tenant_id = ? AND user_id = ?",
                    Integer.class, actor.tenantId(), userId);
            int nextSort = (maxSort == null ? 0 : maxSort) + 10;
            jdbc.update(
                    "INSERT INTO tq_user_page_star (tenant_id, user_id, app_code, page_code, page_url, page_title, group_label, sort_order) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    actor.tenantId(), userId, appCode, pageCode, pageUrl, pageTitle, groupLabel, nextSort);
        }

        List<Long> allFavoriteIds = jdbc.queryForList(
                "SELECT id FROM tq_user_page_star WHERE tenant_id = ? AND user_id = ? ORDER BY sort_order DESC, id DESC",
                Long.class, actor.tenantId(), userId);
        if (allFavoriteIds.size() > MAX_FAVORITES_PER_USER) {
            for (int i = MAX_FAVORITES_PER_USER; i < allFavoriteIds.size(); i++) {
                jdbc.update("DELETE FROM tq_user_page_star WHERE id = ? AND tenant_id = ?", allFavoriteIds.get(i), actor.tenantId());
            }
        }
        return listFavorites(actor, loadEffectiveSubscribedApps(actor.tenantId()));
    }

    @Override
    public List<Map<String, Object>> removeFavorite(ActorContext actor, String pageUrl) {
        long userId = requireUserId(actor);
        String normalized = normalizePageUrl(pageUrl);
        if (!normalized.isEmpty()) {
            jdbc.update("DELETE FROM tq_user_page_star WHERE tenant_id = ? AND user_id = ? AND page_url = ?",
                    actor.tenantId(), userId, normalized);
        }
        return listFavorites(actor, loadEffectiveSubscribedApps(actor.tenantId()));
    }

    @Override
    public List<Map<String, Object>> recordRecent(ActorContext actor, Map<String, Object> body) {
        long userId = requireUserId(actor);
        String pageUrl = normalizePageUrl(requireText(body, "pageUrl", "页面路径不能为空"));
        if (pageUrl.endsWith("/workbench")) {
            return listRecents(actor, loadEffectiveSubscribedApps(actor.tenantId()));
        }
        String appCode = resolveAppCode(str(body.get("appCode")), pageUrl);
        String pageTitle = requireText(body, "pageTitle", "页面标题不能为空");
        String pageCode = str(body.get("pageCode"));
        String groupLabel = str(body.get("groupLabel"));

        int updated = jdbc.update(
                "UPDATE tq_user_page_recent SET app_code = ?, page_code = ?, page_title = ?, group_label = ?, "
                        + "visit_count = visit_count + 1, last_visited_at = CURRENT_TIMESTAMP "
                        + "WHERE tenant_id = ? AND user_id = ? AND page_url = ?",
                appCode, pageCode, pageTitle, groupLabel, actor.tenantId(), userId, pageUrl);
        if (updated == 0) {
            jdbc.update(
                    "INSERT INTO tq_user_page_recent (tenant_id, user_id, app_code, page_code, page_url, page_title, group_label, visit_count, last_visited_at) "
                            + "VALUES (?, ?, ?, ?, ?, ?, ?, 1, CURRENT_TIMESTAMP)",
                    actor.tenantId(), userId, appCode, pageCode, pageUrl, pageTitle, groupLabel);
        }

        List<Long> allIds = jdbc.queryForList(
                "SELECT id FROM tq_user_page_recent WHERE tenant_id = ? AND user_id = ? ORDER BY last_visited_at DESC, id DESC",
                Long.class, actor.tenantId(), userId);
        if (allIds.size() > MAX_RECENTS_PER_USER) {
            for (int i = MAX_RECENTS_PER_USER; i < allIds.size(); i++) {
                jdbc.update("DELETE FROM tq_user_page_recent WHERE id = ? AND tenant_id = ?", allIds.get(i), actor.tenantId());
            }
        }
        return listRecents(actor, loadEffectiveSubscribedApps(actor.tenantId()));
    }

    private List<Map<String, Object>> listFavorites(ActorContext actor, Set<String> effectiveApps) {
        if (actor.userId() == null) return List.of();
        Map<String, String> appNames = loadAppNameMap();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT app_code, page_code, page_url, page_title, group_label, create_time "
                        + "FROM tq_user_page_star WHERE tenant_id = ? AND user_id = ? ORDER BY sort_order ASC, id ASC",
                actor.tenantId(), actor.userId())) {
            String appCode = str(r.get("app_code"));
            if (!effectiveApps.contains(appCode)) continue;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("appCode", appCode);
            item.put("appName", appNames.getOrDefault(appCode, appCode));
            item.put("pageCode", str(r.get("page_code")));
            item.put("pageUrl", str(r.get("page_url")));
            item.put("pageTitle", str(r.get("page_title")));
            item.put("groupLabel", str(r.get("group_label")));
            item.put("createdAt", isoUtc(r.get("create_time")));
            out.add(item);
        }
        if (out.size() > MAX_FAVORITES_PER_USER) {
            return new ArrayList<>(out.subList(out.size() - MAX_FAVORITES_PER_USER, out.size()));
        }
        return out;
    }

    private List<Map<String, Object>> listRecents(ActorContext actor, Set<String> effectiveApps) {
        if (actor.userId() == null) return List.of();
        Map<String, String> appNames = loadAppNameMap();
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT app_code, page_code, page_url, page_title, group_label, visit_count, last_visited_at "
                        + "FROM tq_user_page_recent WHERE tenant_id = ? AND user_id = ? ORDER BY last_visited_at DESC, id DESC",
                actor.tenantId(), actor.userId())) {
            String appCode = str(r.get("app_code"));
            if (!effectiveApps.contains(appCode)) continue;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("appCode", appCode);
            item.put("appName", appNames.getOrDefault(appCode, appCode));
            item.put("pageCode", str(r.get("page_code")));
            item.put("pageUrl", str(r.get("page_url")));
            item.put("pageTitle", str(r.get("page_title")));
            item.put("groupLabel", str(r.get("group_label")));
            item.put("visitCount", ((Number) r.get("visit_count")).intValue());
            item.put("lastVisitedAt", isoUtc(r.get("last_visited_at")));
            out.add(item);
            if (out.size() >= MAX_RECENTS_PER_USER) break;
        }
        return out;
    }

    private Map<String, String> loadAppNameMap() {
        Map<String, String> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT app_code, app_name FROM tq_app")) {
            map.put(str(r.get("app_code")), str(r.get("app_name")));
        }
        return map;
    }

    private Set<String> loadEffectiveSubscribedApps(long tenantId) {
        List<String> codes = jdbc.queryForList(
                "SELECT s.app_code FROM tq_tenant_app_subscription s "
                        + "LEFT JOIN tq_app a ON a.app_code = s.app_code "
                        + "WHERE s.tenant_id = ? "
                        + "AND s.effective_from <= CURRENT_TIMESTAMP "
                        + "AND (s.effective_to IS NULL OR s.effective_to >= CURRENT_TIMESTAMP) "
                        + "ORDER BY COALESCE(a.sort_order, 999), s.app_code",
                String.class, tenantId);
        return new LinkedHashSet<>(codes);
    }

    private Set<Long> loadEffectiveGrantedMenuIds(ActorContext actor) {
        if (actor.staffId() == null) return Set.of();
        Map<Long, List<Long>> parentsMap = new HashMap<>();
        for (Map<String, Object> p : jdbc.queryForList("SELECT role_id, parent_role_id FROM tq_role_inheritance")) {
            parentsMap.computeIfAbsent(((Number) p.get("role_id")).longValue(), k -> new ArrayList<>())
                    .add(((Number) p.get("parent_role_id")).longValue());
        }
        Set<Long> effectiveRoleIds = new LinkedHashSet<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT r.id FROM tq_staff_role sr JOIN tq_role r ON r.id = sr.role_id WHERE sr.staff_id = ? AND r.deleted = FALSE",
                actor.staffId())) {
            long rid = ((Number) r.get("id")).longValue();
            effectiveRoleIds.add(rid);
            effectiveRoleIds.addAll(RolePolicy.collectAncestors(rid, parentsMap));
        }
        Set<Long> menuIds = new LinkedHashSet<>();
        for (Long rid : effectiveRoleIds) {
            for (Map<String, Object> mg : jdbc.queryForList("SELECT menu_id FROM tq_role_menu_grant WHERE role_id = ?", rid)) {
                menuIds.add(((Number) mg.get("menu_id")).longValue());
            }
        }
        return menuIds;
    }

    private long requireUserId(ActorContext actor) {
        if (actor.userId() == null) {
            throw TianquanBizException.unauthorized("登录用户身份无效");
        }
        return actor.userId();
    }

    private String normalizePageUrl(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        int q = s.indexOf('?');
        if (q >= 0) s = s.substring(0, q);
        int h = s.indexOf('#');
        if (h >= 0) s = s.substring(0, h);
        if (!s.isEmpty() && !s.startsWith("/")) {
            s = "/" + s;
        }
        if (s.length() > 1 && s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        if (!s.startsWith("/xingyuan/")) {
            throw TianquanBizException.badRequest("仅支持收藏或记录星垣工作台业务子页面路径");
        }
        return s;
    }

    private String resolveAppCode(String explicitAppCode, String pageUrl) {
        if (explicitAppCode != null && !explicitAppCode.isBlank()) {
            return explicitAppCode.trim().toLowerCase(Locale.ROOT);
        }
        String prefix = "/xingyuan/";
        if (pageUrl.startsWith(prefix)) {
            String rest = pageUrl.substring(prefix.length());
            int slash = rest.indexOf('/');
            return (slash > 0 ? rest.substring(0, slash) : rest).toLowerCase(Locale.ROOT);
        }
        return "tianquan";
    }
}

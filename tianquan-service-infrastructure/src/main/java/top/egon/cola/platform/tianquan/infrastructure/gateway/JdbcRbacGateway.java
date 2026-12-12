package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.domain.gateway.RbacGateway;
import top.egon.cola.platform.tianquan.domain.rbac.DataScopePolicy;
import top.egon.cola.platform.tianquan.domain.rbac.RolePolicy;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.infrastructure.json.TianquanJsonSupport;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static top.egon.cola.platform.tianquan.infrastructure.gateway.JdbcSupport.*;

@Repository
public class JdbcRbacGateway implements RbacGateway {

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final OperationLogGateway opLog;

    public JdbcRbacGateway(JdbcTemplate jdbc, TianquanJsonSupport json, OperationLogGateway opLog) {
        this.jdbc = jdbc;
        this.json = json;
        this.opLog = opLog;
    }

    @Override
    public Set<String> subscribedApps(long tenantId) {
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

    @Override
    public Set<String> configuredSubscribedApps(long tenantId) {
        List<String> codes = jdbc.queryForList(
                "SELECT s.app_code FROM tq_tenant_app_subscription s "
                        + "LEFT JOIN tq_app a ON a.app_code = s.app_code "
                        + "WHERE s.tenant_id = ? "
                        + "ORDER BY COALESCE(a.sort_order, 999), s.app_code",
                String.class, tenantId);
        if (!codes.isEmpty()) {
            return new LinkedHashSet<>(codes);
        }
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT subscribed_apps FROM tq_tenant WHERE deleted = FALSE AND id = ?", tenantId);
        if (rows.isEmpty()) return Set.of("tianquan");
        return new LinkedHashSet<>(json.parseStringList(rows.getFirst().get("subscribed_apps")));
    }

    @Override
    public List<Map<String, Object>> listRoleGroups(ActorContext actor) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, code, name, note FROM tq_role_group WHERE deleted = FALSE ORDER BY tenant_id, id");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!actor.superAdmin() && tid != 0L && tid != actor.tenantId()) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("tenantId", tid);
            m.put("originType", RolePolicy.originType(tid, false));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("note", r.get("note"));
            out.add(m);
        }
        return out;
    }

    @Override
    public Map<String, Object> createRoleGroup(ActorContext actor, Map<String, Object> body) {
        String code = requireText(body, "code", "角色组编码不能为空");
        String name = requireText(body, "name", "角色组名称不能为空");
        String note = str(body.get("note"));
        long tenantId = actor.superAdmin() ? 0L : actor.tenantId();
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_role_group (tenant_id, code, name, note) VALUES (?, ?, ?, ?)",
                tenantId, code, name, note);
        opLog.record(actor, "IAM_RBAC", "tianquan", "ROLE_GROUP_CREATE", "SUCCESS",
                Map.of("groupId", id, "code", code, "name", name));
        return Map.of("id", id, "tenantId", tenantId, "code", code, "name", name, "note", note);
    }

    @Override
    public List<Map<String, Object>> listRoles(ActorContext actor, Long groupId, String name, String code, String originType, String status) {
        Set<String> subApps = subscribedApps(actor.tenantId());
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, group_id, app_code, code, name, is_platform_admin, status, note "
                        + "FROM tq_role WHERE deleted = FALSE ORDER BY tenant_id, id");

        Map<Long, List<Long>> parentsMap = loadPairs("SELECT role_id, parent_role_id FROM tq_role_inheritance", "role_id", "parent_role_id");
        Map<Long, List<Long>> mutexMap = loadPairs("SELECT role_id, mutex_role_id FROM tq_role_mutex", "role_id", "mutex_role_id");
        Map<Long, Integer> staffCountMap = loadCounts("SELECT role_id, COUNT(*) AS cnt FROM tq_staff_role GROUP BY role_id", "role_id");
        Map<Long, Integer> pageCountMap = loadCounts("SELECT role_id, COUNT(*) AS cnt FROM tq_role_menu_grant GROUP BY role_id", "role_id");
        Map<Long, Integer> actionCountMap = loadCounts("SELECT role_id, COUNT(*) AS cnt FROM tq_role_action_grant GROUP BY role_id", "role_id");

        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            long id = ((Number) r.get("id")).longValue();
            long tid = ((Number) r.get("tenant_id")).longValue();
            boolean platformAdmin = Boolean.TRUE.equals(r.get("is_platform_admin"));
            String appCode = str(r.get("app_code"));

            if (!RolePolicy.isRoleVisible(actor, subApps, tid, platformAdmin, appCode)) continue;
            if (groupId != null && !Objects.equals(groupId, toLong(r.get("group_id")))) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            String orig = RolePolicy.originType(tid, platformAdmin);
            if (!matchesExact(orig, originType)) continue;

            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("tenantId", tid);
            item.put("originType", orig);
            item.put("groupId", r.get("group_id"));
            item.put("appCode", appCode);
            item.put("code", r.get("code"));
            item.put("name", r.get("name"));
            item.put("isPlatformAdmin", platformAdmin);
            item.put("status", r.get("status"));
            item.put("note", r.get("note"));
            item.put("editable", actor.superAdmin() || tid == actor.tenantId());
            item.put("parentRoleIds", parentsMap.getOrDefault(id, List.of()));
            item.put("mutexRoleIds", mutexMap.getOrDefault(id, List.of()));
            item.put("staffCount", staffCountMap.getOrDefault(id, 0));
            item.put("pageCount", pageCountMap.getOrDefault(id, 0));
            item.put("actionCount", actionCountMap.getOrDefault(id, 0));
            out.add(item);
        }
        return out;
    }

    @Override
    public Map<String, Object> createRole(ActorContext actor, Map<String, Object> body) {
        String code = requireText(body, "code", "角色编码不能为空");
        String name = requireText(body, "name", "角色名称不能为空");
        Long groupId = toLong(body.get("groupId"));
        String appCode = strOrDefault(body.get("appCode"), "tianquan");
        String status = strOrDefault(body.get("status"), "ACTIVE");
        String note = str(body.get("note"));
        long tenantId = actor.superAdmin() ? 0L : actor.tenantId();

        Integer dup = jdbc.queryForObject("SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE AND LOWER(code) = LOWER(?)", Integer.class, code);
        if (dup != null && dup > 0) throw TianquanBizException.conflict("角色编码已存在: " + code);

        long id = insertReturningId(jdbc,
                "INSERT INTO tq_role (tenant_id, group_id, app_code, code, name, is_platform_admin, status, note, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, FALSE, ?, ?, ?, ?)",
                tenantId, groupId, appCode, code, name, status, note, actor.userId(), actor.userId());
        replaceRoleRelations(id, ensureBaseRoleInherited(id, code, toLongList(body.get("parentRoleIds"))), toLongList(body.get("mutexRoleIds")));
        opLog.record(actor, "IAM_RBAC", appCode, "ROLE_CREATE", "SUCCESS", Map.of("roleId", id, "code", code, "name", name, "tenantId", tenantId));
        return Map.of("id", id, "code", code, "name", name, "tenantId", tenantId);
    }

    @Override
    public Map<String, Object> updateRole(ActorContext actor, long roleId, Map<String, Object> body) {
        Map<String, Object> existing = requireRole(roleId);
        long tid = ((Number) existing.get("tenant_id")).longValue();
        if (!actor.superAdmin() && tid != actor.tenantId()) throw TianquanBizException.forbidden("无权编辑系统预置角色或其他租户角色");

        String code = requireText(body, "code", "角色编码不能为空");
        String name = requireText(body, "name", "角色名称不能为空");
        Long groupId = toLong(body.get("groupId"));
        String appCode = strOrDefault(body.get("appCode"), str(existing.get("app_code")));
        String status = strOrDefault(body.get("status"), str(existing.get("status")));
        String note = str(body.get("note"));

        Integer dup = jdbc.queryForObject("SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE AND LOWER(code) = LOWER(?) AND id <> ?", Integer.class, code, roleId);
        if (dup != null && dup > 0) throw TianquanBizException.conflict("角色编码已存在: " + code);

        List<Long> parentIds = ensureBaseRoleInherited(roleId, code, toLongList(body.get("parentRoleIds")));
        Map<Long, List<Long>> parentsMap = loadPairs("SELECT role_id, parent_role_id FROM tq_role_inheritance", "role_id", "parent_role_id");
        for (Long parentId : parentIds) {
            if (RolePolicy.wouldCycle(roleId, parentId, parentsMap)) {
                throw TianquanBizException.badRequest("不能继承角色 " + parentId + "：会形成循环继承");
            }
        }
        jdbc.update("UPDATE tq_role SET group_id = ?, app_code = ?, code = ?, name = ?, status = ?, note = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                groupId, appCode, code, name, status, note, actor.userId(), roleId);
        replaceRoleRelations(roleId, parentIds, toLongList(body.get("mutexRoleIds")));
        opLog.record(actor, "IAM_RBAC", appCode, "ROLE_UPDATE", "SUCCESS", Map.of("roleId", roleId, "code", code, "name", name));
        return Map.of("id", roleId, "code", code, "name", name);
    }

    @Override
    public void deleteRole(ActorContext actor, long roleId, String reason) {
        Map<String, Object> existing = requireRole(roleId);
        long tid = ((Number) existing.get("tenant_id")).longValue();
        if (tid <= 0) throw TianquanBizException.conflict("平台系统及预置模板角色不可删除");
        if (!actor.superAdmin() && tid != actor.tenantId()) throw TianquanBizException.forbidden("无权删除其他租户角色");
        Integer bound = jdbc.queryForObject("SELECT COUNT(*) FROM tq_staff_role WHERE role_id = ?", Integer.class, roleId);
        if (bound != null && bound > 0) throw TianquanBizException.conflict("无法删除：仍有 " + bound + " 名职员绑定了此角色");

        jdbc.update("UPDATE tq_role SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?", actor.userId(), roleId);
        jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_inheritance WHERE role_id = ? OR parent_role_id = ?", roleId, roleId);
        jdbc.update("DELETE FROM tq_role_mutex WHERE role_id = ? OR mutex_role_id = ?", roleId, roleId);
        opLog.record(actor, "IAM_RBAC", str(existing.get("app_code")), "ROLE_DELETE", "SUCCESS",
                Map.of("roleId", roleId, "code", existing.get("code"), "name", existing.get("name"), "reason", str(reason)));
    }

    @Override
    public Map<String, Object> getRoleGrants(ActorContext actor, long roleId) {
        Map<String, Object> role = requireRole(roleId);
        long tid = ((Number) role.get("tenant_id")).longValue();

        Map<Long, List<Long>> parentsMap = loadPairs("SELECT role_id, parent_role_id FROM tq_role_inheritance", "role_id", "parent_role_id");
        Set<Long> ancestorIds = RolePolicy.collectAncestors(roleId, parentsMap);
        Map<Long, List<Map<String, Object>>> inhPages = new LinkedHashMap<>();
        Map<Long, List<Map<String, Object>>> inhActions = new LinkedHashMap<>();
        Map<Long, List<Map<String, Object>>> inhFields = new LinkedHashMap<>();
        for (Long ancId : ancestorIds) {
            String ancName = jdbc.queryForObject("SELECT name FROM tq_role WHERE id = ?", String.class, ancId);
            loadDirectMenuGrants(ancId).forEach((mid, cfg) -> {
                Map<String, Object> copy = new LinkedHashMap<>(cfg);
                copy.put("roleName", ancName);
                inhPages.computeIfAbsent(mid, k -> new ArrayList<>()).add(copy);
            });
            loadDirectActionGrants(ancId).forEach((aid, cfg) -> {
                Map<String, Object> copy = new LinkedHashMap<>(cfg);
                copy.put("roleName", ancName);
                inhActions.computeIfAbsent(aid, k -> new ArrayList<>()).add(copy);
            });
            loadDirectFieldGrants(ancId).forEach((fid, acc) ->
                    inhFields.computeIfAbsent(fid, k -> new ArrayList<>()).add(Map.of("roleName", ancName, "accessLevel", acc)));
        }

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("roleId", roleId);
        res.put("roleCode", role.get("code"));
        res.put("roleName", role.get("name"));
        res.put("editable", actor.superAdmin() || tid == actor.tenantId());
        res.put("pages", loadDirectMenuGrants(roleId));
        res.put("actions", loadDirectActionGrants(roleId));
        res.put("fields", loadDirectFieldGrants(roleId));
        res.put("inheritedPages", inhPages);
        res.put("inheritedActions", inhActions);
        res.put("inheritedFields", inhFields);
        res.put("ceiling", tid > 0 ? computeTenantCeiling(subscribedApps(tid)) : null);
        return res;
    }

    @Override
    @SuppressWarnings("unchecked")
    public Map<String, Object> saveRoleGrants(ActorContext actor, long roleId, Map<String, Object> body) {
        Map<String, Object> role = requireRole(roleId);
        long tid = ((Number) role.get("tenant_id")).longValue();
        if (!actor.superAdmin() && tid != actor.tenantId()) throw TianquanBizException.forbidden("无权修改该角色的权限配置");

        Map<String, Object> pagesInput = body.get("pages") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        Map<String, Object> actionsInput = body.get("actions") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        Map<String, Object> fieldsInput = body.get("fields") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();

        Map<Long, Long> actionToMenu = new HashMap<>();
        Map<Long, String> actionNames = new HashMap<>();
        for (Map<String, Object> a : jdbc.queryForList("SELECT id, menu_id, name FROM tq_resource_action WHERE deleted = FALSE")) {
            long aid = ((Number) a.get("id")).longValue();
            actionToMenu.put(aid, ((Number) a.get("menu_id")).longValue());
            actionNames.put(aid, str(a.get("name")));
        }

        Map<Long, String> pageScopes = new LinkedHashMap<>();
        Map<Long, List<Map<String, Object>>> pageTargetsMap = new LinkedHashMap<>();
        for (var e : pagesInput.entrySet()) {
            long menuId = Long.parseLong(e.getKey());
            Map<String, Object> cfg = e.getValue() instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
            pageScopes.put(menuId, strOrDefault(cfg.get("scope"), "ALL"));
            pageTargetsMap.put(menuId, cfg.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of());
        }

        List<String> shrunkActions = new ArrayList<>();
        Map<Long, Map<String, Object>> normalizedActions = new LinkedHashMap<>();
        for (var e : actionsInput.entrySet()) {
            long actionId = Long.parseLong(e.getKey());
            Long menuId = actionToMenu.get(actionId);
            if (menuId == null) continue;
            if (!pageScopes.containsKey(menuId)) {
                pageScopes.put(menuId, "ALL");
                pageTargetsMap.put(menuId, List.of());
            }
            String parentScope = pageScopes.get(menuId);
            List<Map<String, Object>> parentTargets = pageTargetsMap.getOrDefault(menuId, List.of());
            Map<String, Object> cfg = e.getValue() instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
            String btnScope = strOrDefault(cfg.get("scope"), "FOLLOW_PAGE");
            List<Map<String, Object>> btnTargets = cfg.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();

            if (!DataScopePolicy.isScopeWithin(btnScope, parentScope)) {
                btnScope = "FOLLOW_PAGE";
                btnTargets = List.of();
                shrunkActions.add(actionNames.getOrDefault(actionId, String.valueOf(actionId)));
            } else if (("REGION".equals(parentScope) || "CUSTOM".equals(parentScope))
                    && parentScope.equals(btnScope) && !parentTargets.isEmpty() && !btnTargets.isEmpty()) {
                Set<String> allowedKeys = new HashSet<>();
                for (Map<String, Object> pt : parentTargets) allowedKeys.add(str(pt.get("type")) + ":" + str(pt.get("id")));
                List<Map<String, Object>> kept = btnTargets.stream()
                        .filter(bt -> allowedKeys.contains(str(bt.get("type")) + ":" + str(bt.get("id")))).toList();
                if (kept.size() != btnTargets.size()) {
                    btnScope = kept.isEmpty() ? "FOLLOW_PAGE" : btnScope;
                    btnTargets = kept.isEmpty() ? List.of() : kept;
                    shrunkActions.add(actionNames.getOrDefault(actionId, String.valueOf(actionId)));
                }
            }
            normalizedActions.put(actionId, Map.of("scope", btnScope, "targets", btnTargets));
        }

        jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ?", roleId);
        for (var e : pageScopes.entrySet()) {
            jdbc.update("INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES (?, ?, ?, ?)",
                    roleId, e.getKey(), e.getValue(), json.toJson(pageTargetsMap.getOrDefault(e.getKey(), List.of()), "[]"));
        }
        jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ?", roleId);
        for (var e : normalizedActions.entrySet()) {
            jdbc.update("INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES (?, ?, ?, ?)",
                    roleId, e.getKey(), e.getValue().get("scope"), json.toJson(e.getValue().get("targets"), "[]"));
        }
        jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ?", roleId);
        for (var e : fieldsInput.entrySet()) {
            jdbc.update("INSERT INTO tq_role_field_grant (role_id, field_id, access_level) VALUES (?, ?, ?)",
                    roleId, Long.parseLong(e.getKey()), strOrDefault(e.getValue(), "READONLY"));
        }

        List<String> cascadedRoles = tid == 0L ? cascadePruneAllTenants() : List.of();
        opLog.record(actor, "IAM_RBAC", str(role.get("app_code")), "ROLE_GRANT_UPDATE", "SUCCESS",
                Map.of("roleId", roleId, "roleCode", role.get("code"), "pageCount", pageScopes.size(),
                        "actionCount", normalizedActions.size(), "shrunkActions", shrunkActions, "cascadedRoles", cascadedRoles));
        return Map.of("roleId", roleId, "pageCount", pageScopes.size(), "actionCount", normalizedActions.size(),
                "shrunkActions", shrunkActions, "cascadedRoles", cascadedRoles);
    }

    @Override
    public List<Map<String, Object>> resolveOrgsByRegionTargets(long tenantId, List<Map<String, Object>> targets) {
        if (targets == null || targets.isEmpty()) return List.of();
        List<Map<String, Object>> allRegions = jdbc.queryForList(
                "SELECT id, parent_id FROM tq_region WHERE deleted = FALSE AND tenant_id = ?", tenantId);
        Map<Long, List<Long>> childrenByParent = new HashMap<>();
        for (Map<String, Object> r : allRegions) {
            Long pid = toLong(r.get("parent_id"));
            if (pid != null) childrenByParent.computeIfAbsent(pid, k -> new ArrayList<>()).add(((Number) r.get("id")).longValue());
        }
        Set<Long> matchedRegionIds = new LinkedHashSet<>();
        for (Map<String, Object> t : targets) {
            if (!"REGION".equalsIgnoreCase(str(t.get("type")))) continue;
            Long rid = toLong(t.get("id"));
            if (rid == null) continue;
            boolean includeSub = !Boolean.FALSE.equals(t.get("includeSub"));
            Deque<Long> q = new ArrayDeque<>();
            q.add(rid);
            while (!q.isEmpty()) {
                Long cur = q.poll();
                if (matchedRegionIds.add(cur) && includeSub) q.addAll(childrenByParent.getOrDefault(cur, List.of()));
            }
        }
        if (matchedRegionIds.isEmpty()) return List.of();
        List<Map<String, Object>> matched = new ArrayList<>();
        for (Map<String, Object> o : jdbc.queryForList(
                "SELECT id, code, name, region_id FROM tq_org WHERE deleted = FALSE AND tenant_id = ? AND region_id IS NOT NULL ORDER BY id", tenantId)) {
            Long rid = toLong(o.get("region_id"));
            if (rid != null && matchedRegionIds.contains(rid)) {
                matched.add(Map.of("id", o.get("id"), "code", o.get("code"), "name", o.get("name"), "regionId", rid));
            }
        }
        return matched;
    }

    @Override
    public List<String> cascadePruneAllTenants() {
        List<String> affected = new ArrayList<>();
        for (Map<String, Object> t : jdbc.queryForList("SELECT id FROM tq_tenant WHERE deleted = FALSE")) {
            affected.addAll(cascadePruneTenant(((Number) t.get("id")).longValue()));
        }
        return affected;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<String> cascadePruneTenant(long tenantId) {
        Map<String, Object> ceiling = computeTenantCeiling(configuredSubscribedApps(tenantId));
        Set<Long> allowedMenus = (Set<Long>) ceiling.get("menuIds");
        Set<Long> allowedActions = (Set<Long>) ceiling.get("actionIds");
        Map<Long, String> maxFields = (Map<Long, String>) ceiling.get("fields");
        List<String> affected = new ArrayList<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT id, name FROM tq_role WHERE deleted = FALSE AND tenant_id = ?", tenantId)) {
            long roleId = ((Number) r.get("id")).longValue();
            boolean touched = false;
            for (Long mid : loadDirectMenuGrants(roleId).keySet()) {
                if (!allowedMenus.contains(mid)) { jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ? AND menu_id = ?", roleId, mid); touched = true; }
            }
            for (Long aid : loadDirectActionGrants(roleId).keySet()) {
                if (!allowedActions.contains(aid)) { jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ? AND action_id = ?", roleId, aid); touched = true; }
            }
            for (var fe : loadDirectFieldGrants(roleId).entrySet()) {
                String maxAcc = maxFields.getOrDefault(fe.getKey(), "HIDDEN");
                if (DataScopePolicy.fieldRank(fe.getValue()) > DataScopePolicy.fieldRank(maxAcc)) {
                    if ("HIDDEN".equals(maxAcc)) jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ? AND field_id = ?", roleId, fe.getKey());
                    else jdbc.update("UPDATE tq_role_field_grant SET access_level = ? WHERE role_id = ? AND field_id = ?", maxAcc, roleId, fe.getKey());
                    touched = true;
                }
            }
            if (touched) affected.add(str(r.get("name")));
        }
        return affected;
    }

    @Override
    public List<Map<String, Object>> listCatalogApps(ActorContext actor, boolean onlySubscribed) {
        Set<String> sub = onlySubscribed ? subscribedApps(actor.tenantId()) : null;
        List<Map<String, Object>> apps = jdbc.queryForList("SELECT app_code, app_name, domain_name, default_path, status FROM tq_app ORDER BY sort_order, app_code");
        List<Map<String, Object>> menus = jdbc.queryForList("SELECT id, app_code, group_name, code, name, route, super_only, sort_order FROM tq_resource_menu WHERE deleted = FALSE ORDER BY sort_order, id");
        List<Map<String, Object>> actions = jdbc.queryForList("SELECT id, menu_id, code, name FROM tq_resource_action WHERE deleted = FALSE ORDER BY id");
        List<Map<String, Object>> fields = jdbc.queryForList("SELECT id, menu_id, field_key, name, sensitive, default_access FROM tq_resource_field WHERE deleted = FALSE ORDER BY id");

        Map<Long, List<Map<String, Object>>> actionsByMenu = new HashMap<>();
        for (Map<String, Object> a : actions) {
            actionsByMenu.computeIfAbsent(((Number) a.get("menu_id")).longValue(), k -> new ArrayList<>())
                    .add(Map.of("id", a.get("id"), "menuId", a.get("menu_id"), "code", a.get("code"), "name", a.get("name")));
        }
        Map<Long, List<Map<String, Object>>> fieldsByMenu = new HashMap<>();
        for (Map<String, Object> f : fields) {
            Map<String, Object> fm = new LinkedHashMap<>();
            fm.put("id", f.get("id"));
            fm.put("menuId", f.get("menu_id"));
            fm.put("key", f.get("field_key"));
            fm.put("name", f.get("name"));
            fm.put("sensitive", Boolean.TRUE.equals(f.get("sensitive")));
            fm.put("defaultAccess", f.get("default_access"));
            fieldsByMenu.computeIfAbsent(((Number) f.get("menu_id")).longValue(), k -> new ArrayList<>()).add(fm);
        }
        Map<String, List<Map<String, Object>>> menusByApp = new HashMap<>();
        for (Map<String, Object> m : menus) {
            boolean superOnly = Boolean.TRUE.equals(m.get("super_only"));
            if (onlySubscribed && superOnly && !actor.superAdmin()) continue;
            long mid = ((Number) m.get("id")).longValue();
            Map<String, Object> mm = new LinkedHashMap<>();
            mm.put("id", mid);
            mm.put("appCode", m.get("app_code"));
            mm.put("group", m.get("group_name"));
            mm.put("code", m.get("code"));
            mm.put("name", m.get("name"));
            mm.put("route", m.get("route"));
            mm.put("superOnly", superOnly);
            mm.put("actions", actionsByMenu.getOrDefault(mid, List.of()));
            mm.put("fields", fieldsByMenu.getOrDefault(mid, List.of()));
            menusByApp.computeIfAbsent(str(m.get("app_code")), k -> new ArrayList<>()).add(mm);
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> a : apps) {
            String code = str(a.get("app_code"));
            if (sub != null && !sub.contains(code)) continue;
            Map<String, Object> am = new LinkedHashMap<>();
            am.put("appCode", code);
            am.put("appName", a.get("app_name"));
            am.put("domain", a.get("domain_name"));
            am.put("defaultPath", a.get("default_path"));
            am.put("status", a.get("status"));
            am.put("menus", menusByApp.getOrDefault(code, List.of()));
            out.add(am);
        }
        return out;
    }

    @Override
    public Map<String, Object> createMenu(ActorContext actor, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String appCode = requireText(body, "appCode", "应用编码不能为空");
        String group = requireText(body, "group", "所属分组不能为空");
        String code = requireText(body, "code", "页面编码不能为空");
        String name = requireText(body, "name", "页面名称不能为空");
        String route = requireText(body, "route", "页面路由不能为空");
        long id = insertReturningId(jdbc,
                "INSERT INTO tq_resource_menu (app_code, group_name, code, name, route, super_only) VALUES (?, ?, ?, ?, ?, ?)",
                appCode, group, code, name, route, Boolean.TRUE.equals(body.get("superOnly")));
        opLog.record(actor, "IAM_CATALOG", appCode, "CATALOG_MENU_CREATE", "SUCCESS", Map.of("menuId", id, "code", code, "name", name));
        return Map.of("id", id, "appCode", appCode, "group", group, "code", code, "name", name, "route", route);
    }

    @Override
    public Map<String, Object> updateMenu(ActorContext actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String group = requireText(body, "group", "所属分组不能为空");
        String code = requireText(body, "code", "页面编码不能为空");
        String name = requireText(body, "name", "页面名称不能为空");
        String route = requireText(body, "route", "页面路由不能为空");
        if (jdbc.update("UPDATE tq_resource_menu SET group_name = ?, code = ?, name = ?, route = ?, super_only = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                group, code, name, route, Boolean.TRUE.equals(body.get("superOnly")), menuId) == 0) {
            throw TianquanBizException.badRequest("页面不存在: " + menuId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_MENU_UPDATE", "SUCCESS", Map.of("menuId", menuId, "code", code, "name", name));
        return Map.of("id", menuId, "group", group, "code", code, "name", name, "route", route);
    }

    @Override
    public void deleteMenu(ActorContext actor, long menuId, String reason) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_action_grant WHERE action_id IN (SELECT id FROM tq_resource_action WHERE menu_id = ?)", menuId);
        jdbc.update("DELETE FROM tq_role_field_grant WHERE field_id IN (SELECT id FROM tq_resource_field WHERE menu_id = ?)", menuId);
        jdbc.update("DELETE FROM tq_role_menu_grant WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_action SET deleted = TRUE WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_field SET deleted = TRUE WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_menu SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", menuId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_MENU_DELETE", "SUCCESS", Map.of("menuId", menuId, "reason", str(reason)));
    }

    @Override
    public Map<String, Object> createAction(ActorContext actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "按钮编码不能为空");
        String name = requireText(body, "name", "按钮名称不能为空");
        long id = insertReturningId(jdbc, "INSERT INTO tq_resource_action (menu_id, code, name) VALUES (?, ?, ?)", menuId, code, name);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_CREATE", "SUCCESS", Map.of("menuId", menuId, "actionId", id, "code", code));
        return Map.of("id", id, "menuId", menuId, "code", code, "name", name);
    }

    @Override
    public Map<String, Object> updateAction(ActorContext actor, long actionId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "按钮编码不能为空");
        String name = requireText(body, "name", "按钮名称不能为空");
        if (jdbc.update("UPDATE tq_resource_action SET code = ?, name = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE", code, name, actionId) == 0) {
            throw TianquanBizException.badRequest("按钮不存在: " + actionId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_UPDATE", "SUCCESS", Map.of("actionId", actionId, "code", code));
        return Map.of("id", actionId, "code", code, "name", name);
    }

    @Override
    public void deleteAction(ActorContext actor, long actionId) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_action_grant WHERE action_id = ?", actionId);
        jdbc.update("UPDATE tq_resource_action SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", actionId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_DELETE", "SUCCESS", Map.of("actionId", actionId));
    }

    @Override
    public Map<String, Object> createField(ActorContext actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String key = requireText(body, "key", "字段 Key 不能为空");
        String name = requireText(body, "name", "字段名称不能为空");
        boolean sensitive = Boolean.TRUE.equals(body.get("sensitive"));
        String defaultAccess = strOrDefault(body.get("defaultAccess"), "WRITABLE");
        long id = insertReturningId(jdbc, "INSERT INTO tq_resource_field (menu_id, field_key, name, sensitive, default_access) VALUES (?, ?, ?, ?, ?)",
                menuId, key, name, sensitive, defaultAccess);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_CREATE", "SUCCESS", Map.of("menuId", menuId, "fieldId", id, "key", key));
        return Map.of("id", id, "menuId", menuId, "key", key, "name", name, "sensitive", sensitive, "defaultAccess", defaultAccess);
    }

    @Override
    public Map<String, Object> updateField(ActorContext actor, long fieldId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String key = requireText(body, "key", "字段 Key 不能为空");
        String name = requireText(body, "name", "字段名称不能为空");
        boolean sensitive = Boolean.TRUE.equals(body.get("sensitive"));
        String defaultAccess = strOrDefault(body.get("defaultAccess"), "WRITABLE");
        if (jdbc.update("UPDATE tq_resource_field SET field_key = ?, name = ?, sensitive = ?, default_access = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                key, name, sensitive, defaultAccess, fieldId) == 0) {
            throw TianquanBizException.badRequest("字段不存在: " + fieldId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_UPDATE", "SUCCESS", Map.of("fieldId", fieldId, "key", key));
        return Map.of("id", fieldId, "key", key, "name", name, "sensitive", sensitive, "defaultAccess", defaultAccess);
    }

    @Override
    public void deleteField(ActorContext actor, long fieldId) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_field_grant WHERE field_id = ?", fieldId);
        jdbc.update("UPDATE tq_resource_field SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", fieldId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_DELETE", "SUCCESS", Map.of("fieldId", fieldId));
    }

    private Map<String, Object> computeTenantCeiling(Set<String> subApps) {
        Set<Long> menuIds = new LinkedHashSet<>();
        Set<Long> actionIds = new LinkedHashSet<>();
        Map<Long, String> fields = new LinkedHashMap<>();
        for (Map<String, Object> pr : jdbc.queryForList("SELECT id, app_code FROM tq_role WHERE deleted = FALSE AND tenant_id = 0 AND is_platform_admin = FALSE")) {
            if (!subApps.contains(str(pr.get("app_code")))) continue;
            long rid = ((Number) pr.get("id")).longValue();
            menuIds.addAll(loadDirectMenuGrants(rid).keySet());
            actionIds.addAll(loadDirectActionGrants(rid).keySet());
            loadDirectFieldGrants(rid).forEach((fid, acc) -> {
                String cur = fields.get(fid);
                if (cur == null || DataScopePolicy.fieldRank(acc) > DataScopePolicy.fieldRank(cur)) fields.put(fid, acc);
            });
        }
        return Map.of("menuIds", menuIds, "actionIds", actionIds, "fields", fields);
    }

    private Map<Long, Map<String, Object>> loadDirectMenuGrants(long roleId) {
        Map<Long, Map<String, Object>> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT menu_id, data_scope, scope_targets FROM tq_role_menu_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("menu_id")).longValue(),
                    Map.of("scope", strOrDefault(r.get("data_scope"), "ALL"), "targets", json.parseMapList(r.get("scope_targets"))));
        }
        return map;
    }

    private Map<Long, Map<String, Object>> loadDirectActionGrants(long roleId) {
        Map<Long, Map<String, Object>> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT action_id, data_scope, scope_targets FROM tq_role_action_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("action_id")).longValue(),
                    Map.of("scope", strOrDefault(r.get("data_scope"), "FOLLOW_PAGE"), "targets", json.parseMapList(r.get("scope_targets"))));
        }
        return map;
    }

    private Map<Long, String> loadDirectFieldGrants(long roleId) {
        Map<Long, String> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList("SELECT field_id, access_level FROM tq_role_field_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("field_id")).longValue(), strOrDefault(r.get("access_level"), "READONLY"));
        }
        return map;
    }

    private List<Long> ensureBaseRoleInherited(long roleId, String roleCode, List<Long> parentIds) {
        Set<Long> merged = new LinkedHashSet<>(parentIds == null ? List.of() : parentIds);
        if (!JdbcPermissionEvaluator.BASE_USER_ROLE_CODE.equalsIgnoreCase(roleCode)) {
            List<Long> baseIds = jdbc.queryForList(
                    "SELECT id FROM tq_role WHERE deleted = FALSE AND code = ? ORDER BY id LIMIT 1",
                    Long.class, JdbcPermissionEvaluator.BASE_USER_ROLE_CODE);
            if (!baseIds.isEmpty() && baseIds.getFirst() != roleId) {
                merged.add(baseIds.getFirst());
            }
        }
        return new ArrayList<>(merged);
    }

    private void replaceRoleRelations(long roleId, List<Long> parentIds, List<Long> mutexIds) {
        jdbc.update("DELETE FROM tq_role_inheritance WHERE role_id = ?", roleId);
        for (Long pid : new LinkedHashSet<>(parentIds)) if (pid != null && pid != roleId) jdbc.update("INSERT INTO tq_role_inheritance (role_id, parent_role_id) VALUES (?, ?)", roleId, pid);
        jdbc.update("DELETE FROM tq_role_mutex WHERE role_id = ?", roleId);
        for (Long mid : new LinkedHashSet<>(mutexIds)) if (mid != null && mid != roleId) jdbc.update("INSERT INTO tq_role_mutex (role_id, mutex_role_id) VALUES (?, ?)", roleId, mid);
    }

    private Map<String, Object> requireRole(long roleId) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT id, tenant_id, group_id, app_code, code, name, is_platform_admin, status, note FROM tq_role WHERE deleted = FALSE AND id = ?", roleId);
        if (rows.isEmpty()) throw TianquanBizException.badRequest("角色不存在: " + roleId);
        return rows.getFirst();
    }

    private Map<Long, List<Long>> loadPairs(String sql, String keyCol, String valCol) {
        Map<Long, List<Long>> map = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(sql)) {
            map.computeIfAbsent(((Number) r.get(keyCol)).longValue(), k -> new ArrayList<>()).add(((Number) r.get(valCol)).longValue());
        }
        return map;
    }

    private Map<Long, Integer> loadCounts(String sql, String keyCol) {
        Map<Long, Integer> map = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(sql)) map.put(((Number) r.get(keyCol)).longValue(), ((Number) r.get("cnt")).intValue());
        return map;
    }
}

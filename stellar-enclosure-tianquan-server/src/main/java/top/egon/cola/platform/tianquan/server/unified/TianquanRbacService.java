package top.egon.cola.platform.tianquan.server.unified;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.PreparedStatement;
import java.sql.Statement;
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

/**
 * Unified Tianquan RBAC3 & Resource Catalog service:
 * <ul>
 *     <li>Role/Group visibility isolation by {@code tenant_id}: {@code -1} (platform system), {@code 0} (preset template), {@code >0} (tenant custom)</li>
 *     <li>Page grant = page access + query permission ({@code PageQueryScope})</li>
 *     <li>Button action DataScope strictly constrained to {@code <= PageQueryScope} with automatic reverse-shrink</li>
 *     <li>{@code REGION} DataScope compiled via {@code tq_region} descendants -> {@code tq_org.region_id} (no {@code region_id} column needed on business tables)</li>
 *     <li>Ceiling cascade pruning whenever preset roles or tenant {@code subscribed_apps} shrink</li>
 * </ul>
 */
@Service
public class TianquanRbacService {

    public static final Map<String, Set<String>> ALLOWED_CHILD_SCOPES = Map.of(
            "ALL", Set.of("ALL", "ORG_AND_SUB", "ORG", "DEPT_AND_SUB", "DEPT", "REGION", "CUSTOM", "SELF"),
            "ORG_AND_SUB", Set.of("ORG_AND_SUB", "ORG", "DEPT_AND_SUB", "DEPT", "SELF"),
            "ORG", Set.of("ORG", "DEPT_AND_SUB", "DEPT", "SELF"),
            "DEPT_AND_SUB", Set.of("DEPT_AND_SUB", "DEPT", "SELF"),
            "DEPT", Set.of("DEPT", "SELF"),
            "REGION", Set.of("REGION", "SELF"),
            "CUSTOM", Set.of("CUSTOM", "SELF"),
            "SELF", Set.of("SELF")
    );

    public static final Map<String, Integer> FIELD_ACCESS_RANK = Map.of(
            "HIDDEN", 0,
            "MASKED", 1,
            "READONLY", 2,
            "WRITABLE", 3
    );

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final TianquanOperationLogService opLog;

    public TianquanRbacService(JdbcTemplate jdbc, TianquanJsonSupport json, TianquanOperationLogService opLog) {
        this.jdbc = jdbc;
        this.json = json;
        this.opLog = opLog;
    }

    public boolean isScopeWithin(String buttonScope, String pageScope) {
        if (buttonScope == null || "FOLLOW_PAGE".equals(buttonScope)) {
            return true;
        }
        Set<String> allowed = ALLOWED_CHILD_SCOPES.getOrDefault(pageScope, Set.of("SELF"));
        return allowed.contains(buttonScope);
    }

    public Set<String> subscribedApps(long tenantId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT subscribed_apps FROM tq_tenant WHERE deleted = FALSE AND id = ?", tenantId);
        if (rows.isEmpty()) {
            return Set.of("tianquan");
        }
        return new LinkedHashSet<>(json.parseStringList(rows.getFirst().get("subscribed_apps")));
    }

    // ==================== Role Groups ====================

    public List<Map<String, Object>> listRoleGroups(TianquanRequestContext.Actor actor) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, code, name, note FROM tq_role_group WHERE deleted = FALSE ORDER BY tenant_id, id");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            long tid = ((Number) r.get("tenant_id")).longValue();
            if (!actor.superAdmin() && tid != 0L && tid != actor.tenantId()) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("tenantId", tid);
            m.put("originType", originType(tid, false));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("note", r.get("note"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createRoleGroup(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String code = requireText(body, "code", "角色组编码不能为空");
        String name = requireText(body, "name", "角色组名称不能为空");
        String note = str(body.get("note"));
        long tenantId = actor.superAdmin() ? 0L : actor.tenantId();
        long id = insertReturningId(
                "INSERT INTO tq_role_group (tenant_id, code, name, note) VALUES (?, ?, ?, ?)",
                tenantId, code, name, note);
        opLog.record(actor, "IAM_RBAC", "tianquan", "ROLE_GROUP_CREATE", "SUCCESS",
                Map.of("groupId", id, "code", code, "name", name));
        return Map.of("id", id, "tenantId", tenantId, "code", code, "name", name, "note", note);
    }

    // ==================== Roles ====================

    public List<Map<String, Object>> listRoles(
            TianquanRequestContext.Actor actor,
            Long groupId,
            String name,
            String code,
            String originType,
            String status
    ) {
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

            if (!isRoleVisible(actor, subApps, tid, platformAdmin, appCode)) {
                continue;
            }
            if (groupId != null && !Objects.equals(groupId, toLong(r.get("group_id")))) {
                continue;
            }
            if (name != null && !name.isBlank() && !str(r.get("name")).toLowerCase().contains(name.trim().toLowerCase())) {
                continue;
            }
            if (code != null && !code.isBlank() && !str(r.get("code")).toLowerCase().contains(code.trim().toLowerCase())) {
                continue;
            }
            String orig = originType(tid, platformAdmin);
            if (originType != null && !originType.isBlank() && !orig.equalsIgnoreCase(originType.trim())) {
                continue;
            }
            if (status != null && !status.isBlank() && !str(r.get("status")).equalsIgnoreCase(status.trim())) {
                continue;
            }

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

    @Transactional
    public Map<String, Object> createRole(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String code = requireText(body, "code", "角色编码不能为空");
        String name = requireText(body, "name", "角色名称不能为空");
        Long groupId = toLong(body.get("groupId"));
        String appCode = strOrDefault(body.get("appCode"), "tianquan");
        String status = strOrDefault(body.get("status"), "ACTIVE");
        String note = str(body.get("note"));
        long tenantId = actor.superAdmin() ? 0L : actor.tenantId();

        Integer dup = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE AND LOWER(code) = LOWER(?)",
                Integer.class, code);
        if (dup != null && dup > 0) {
            throw new IllegalStateException("角色编码已存在: " + code);
        }

        long id = insertReturningId(
                "INSERT INTO tq_role (tenant_id, group_id, app_code, code, name, is_platform_admin, status, note, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, FALSE, ?, ?, ?, ?)",
                tenantId, groupId, appCode, code, name, status, note, actor.userId(), actor.userId());

        replaceRoleRelations(id, toLongList(body.get("parentRoleIds")), toLongList(body.get("mutexRoleIds")));
        opLog.record(actor, "IAM_RBAC", appCode, "ROLE_CREATE", "SUCCESS",
                Map.of("roleId", id, "code", code, "name", name, "tenantId", tenantId));
        return Map.of("id", id, "code", code, "name", name, "tenantId", tenantId);
    }

    @Transactional
    public Map<String, Object> updateRole(TianquanRequestContext.Actor actor, long roleId, Map<String, Object> body) {
        Map<String, Object> existing = requireRole(roleId);
        long tid = ((Number) existing.get("tenant_id")).longValue();
        if (!actor.superAdmin() && tid != actor.tenantId()) {
            throw new SecurityException("无权编辑系统预置角色或其他租户角色");
        }
        String code = requireText(body, "code", "角色编码不能为空");
        String name = requireText(body, "name", "角色名称不能为空");
        Long groupId = toLong(body.get("groupId"));
        String appCode = strOrDefault(body.get("appCode"), str(existing.get("app_code")));
        String status = strOrDefault(body.get("status"), str(existing.get("status")));
        String note = str(body.get("note"));

        Integer dup = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_role WHERE deleted = FALSE AND LOWER(code) = LOWER(?) AND id <> ?",
                Integer.class, code, roleId);
        if (dup != null && dup > 0) {
            throw new IllegalStateException("角色编码已存在: " + code);
        }

        List<Long> parentIds = toLongList(body.get("parentRoleIds"));
        for (Long parentId : parentIds) {
            if (wouldCycle(roleId, parentId)) {
                throw new IllegalArgumentException("不能继承角色 " + parentId + "：会形成循环继承");
            }
        }

        jdbc.update(
                "UPDATE tq_role SET group_id = ?, app_code = ?, code = ?, name = ?, status = ?, note = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                groupId, appCode, code, name, status, note, actor.userId(), roleId);
        replaceRoleRelations(roleId, parentIds, toLongList(body.get("mutexRoleIds")));
        opLog.record(actor, "IAM_RBAC", appCode, "ROLE_UPDATE", "SUCCESS",
                Map.of("roleId", roleId, "code", code, "name", name));
        return Map.of("id", roleId, "code", code, "name", name);
    }

    @Transactional
    public void deleteRole(TianquanRequestContext.Actor actor, long roleId, String reason) {
        Map<String, Object> existing = requireRole(roleId);
        long tid = ((Number) existing.get("tenant_id")).longValue();
        if (tid <= 0) {
            throw new IllegalStateException("平台系统及预置模板角色不可删除");
        }
        if (!actor.superAdmin() && tid != actor.tenantId()) {
            throw new SecurityException("无权删除其他租户角色");
        }
        Integer bound = jdbc.queryForObject("SELECT COUNT(*) FROM tq_staff_role WHERE role_id = ?", Integer.class, roleId);
        if (bound != null && bound > 0) {
            throw new IllegalStateException("无法删除：仍有 " + bound + " 名职员绑定了此角色");
        }
        jdbc.update("UPDATE tq_role SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ?",
                actor.userId(), roleId);
        jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ?", roleId);
        jdbc.update("DELETE FROM tq_role_inheritance WHERE role_id = ? OR parent_role_id = ?", roleId, roleId);
        jdbc.update("DELETE FROM tq_role_mutex WHERE role_id = ? OR mutex_role_id = ?", roleId, roleId);
        opLog.record(actor, "IAM_RBAC", str(existing.get("app_code")), "ROLE_DELETE", "SUCCESS",
                Map.of("roleId", roleId, "code", existing.get("code"), "name", existing.get("name"), "reason", str(reason)));
    }

    // ==================== Role Grants (Page=Query + Action<=Page + All Fields + Cascade Prune) ====================

    public Map<String, Object> getRoleGrants(TianquanRequestContext.Actor actor, long roleId) {
        Map<String, Object> role = requireRole(roleId);
        long tid = ((Number) role.get("tenant_id")).longValue();

        Map<Long, Map<String, Object>> directPages = loadDirectMenuGrants(roleId);
        Map<Long, Map<String, Object>> directActions = loadDirectActionGrants(roleId);
        Map<Long, String> directFields = loadDirectFieldGrants(roleId);

        Set<Long> ancestorIds = collectAncestorRoleIds(roleId);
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
                    inhFields.computeIfAbsent(fid, k -> new ArrayList<>())
                            .add(Map.of("roleName", ancName, "accessLevel", acc)));
        }

        Map<String, Object> ceiling = tid > 0 ? computeTenantCeiling(tid) : null;

        Map<String, Object> res = new LinkedHashMap<>();
        res.put("roleId", roleId);
        res.put("roleCode", role.get("code"));
        res.put("roleName", role.get("name"));
        res.put("editable", actor.superAdmin() || tid == actor.tenantId());
        res.put("pages", directPages);
        res.put("actions", directActions);
        res.put("fields", directFields);
        res.put("inheritedPages", inhPages);
        res.put("inheritedActions", inhActions);
        res.put("inheritedFields", inhFields);
        res.put("ceiling", ceiling);
        return res;
    }

    @Transactional
    @SuppressWarnings("unchecked")
    public Map<String, Object> saveRoleGrants(TianquanRequestContext.Actor actor, long roleId, Map<String, Object> body) {
        Map<String, Object> role = requireRole(roleId);
        long tid = ((Number) role.get("tenant_id")).longValue();
        if (!actor.superAdmin() && tid != actor.tenantId()) {
            throw new SecurityException("无权修改该角色的权限配置");
        }

        Map<String, Object> pagesInput = body.get("pages") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        Map<String, Object> actionsInput = body.get("actions") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
        Map<String, Object> fieldsInput = body.get("fields") instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();

        // Map actionId -> menuId + name so we can strictly enforce ButtonScope <= PageQueryScope
        Map<Long, Long> actionToMenu = new HashMap<>();
        Map<Long, String> actionNames = new HashMap<>();
        for (Map<String, Object> a : jdbc.queryForList("SELECT id, menu_id, name FROM tq_resource_action WHERE deleted = FALSE")) {
            long aid = ((Number) a.get("id")).longValue();
            actionToMenu.put(aid, ((Number) a.get("menu_id")).longValue());
            actionNames.put(aid, str(a.get("name")));
        }

        // Parse normalized page grants
        Map<Long, String> pageScopes = new LinkedHashMap<>();
        Map<Long, List<Map<String, Object>>> pageTargetsMap = new LinkedHashMap<>();
        for (var e : pagesInput.entrySet()) {
            long menuId = Long.parseLong(e.getKey());
            Map<String, Object> cfg = e.getValue() instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
            String scope = strOrDefault(cfg.get("scope"), "ALL");
            List<Map<String, Object>> targets = cfg.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
            pageScopes.put(menuId, scope);
            pageTargetsMap.put(menuId, targets);
        }

        // Enforce ButtonScope <= PageQueryScope (auto-enabling parent page if action is granted, and auto-shrinking exceeding button scopes!)
        List<String> shrunkActions = new ArrayList<>();
        Map<Long, Map<String, Object>> normalizedActions = new LinkedHashMap<>();
        for (var e : actionsInput.entrySet()) {
            long actionId = Long.parseLong(e.getKey());
            Long menuId = actionToMenu.get(actionId);
            if (menuId == null) {
                continue;
            }
            if (!pageScopes.containsKey(menuId)) {
                pageScopes.put(menuId, "ALL");
                pageTargetsMap.put(menuId, List.of());
            }
            String parentScope = pageScopes.get(menuId);
            List<Map<String, Object>> parentTargets = pageTargetsMap.getOrDefault(menuId, List.of());
            Map<String, Object> cfg = e.getValue() instanceof Map<?, ?> m ? (Map<String, Object>) m : Map.of();
            String btnScope = strOrDefault(cfg.get("scope"), "FOLLOW_PAGE");
            List<Map<String, Object>> btnTargets = cfg.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();

            if (!isScopeWithin(btnScope, parentScope)) {
                btnScope = "FOLLOW_PAGE";
                btnTargets = List.of();
                shrunkActions.add(actionNames.getOrDefault(actionId, String.valueOf(actionId)));
            } else if (("REGION".equals(parentScope) || "CUSTOM".equals(parentScope))
                    && parentScope.equals(btnScope) && !parentTargets.isEmpty() && !btnTargets.isEmpty()) {
                Set<String> allowedKeys = new HashSet<>();
                for (Map<String, Object> pt : parentTargets) {
                    allowedKeys.add(str(pt.get("type")) + ":" + str(pt.get("id")));
                }
                List<Map<String, Object>> kept = btnTargets.stream()
                        .filter(bt -> allowedKeys.contains(str(bt.get("type")) + ":" + str(bt.get("id"))))
                        .toList();
                if (kept.size() != btnTargets.size()) {
                    if (kept.isEmpty()) {
                        btnScope = "FOLLOW_PAGE";
                        btnTargets = List.of();
                    } else {
                        btnTargets = kept;
                    }
                    shrunkActions.add(actionNames.getOrDefault(actionId, String.valueOf(actionId)));
                }
            }
            normalizedActions.put(actionId, Map.of("scope", btnScope, "targets", btnTargets));
        }

        // Persist grants transactionally
        jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ?", roleId);
        for (var e : pageScopes.entrySet()) {
            jdbc.update(
                    "INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES (?, ?, ?, ?)",
                    roleId, e.getKey(), e.getValue(), json.toJson(pageTargetsMap.getOrDefault(e.getKey(), List.of()), "[]"));
        }

        jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ?", roleId);
        for (var e : normalizedActions.entrySet()) {
            jdbc.update(
                    "INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES (?, ?, ?, ?)",
                    roleId, e.getKey(), e.getValue().get("scope"), json.toJson(e.getValue().get("targets"), "[]"));
        }

        jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ?", roleId);
        for (var e : fieldsInput.entrySet()) {
            long fieldId = Long.parseLong(e.getKey());
            String acc = strOrDefault(e.getValue(), "READONLY");
            jdbc.update(
                    "INSERT INTO tq_role_field_grant (role_id, field_id, access_level) VALUES (?, ?, ?)",
                    roleId, fieldId, acc);
        }

        // If a global preset role (tenant_id = 0) was edited in control, cascade prune all tenant custom roles!
        List<String> cascadedRoles = tid == 0L ? cascadePruneAllTenants() : List.of();

        opLog.record(actor, "IAM_RBAC", str(role.get("app_code")), "ROLE_GRANT_UPDATE", "SUCCESS",
                Map.of(
                        "roleId", roleId,
                        "roleCode", role.get("code"),
                        "pageCount", pageScopes.size(),
                        "actionCount", normalizedActions.size(),
                        "fieldCount", fieldsInput.size(),
                        "shrunkActions", shrunkActions,
                        "cascadedRoles", cascadedRoles
                ));
        return Map.of(
                "roleId", roleId,
                "pageCount", pageScopes.size(),
                "actionCount", normalizedActions.size(),
                "shrunkActions", shrunkActions,
                "cascadedRoles", cascadedRoles
        );
    }

    /**
     * Resolves selected regulatory region targets (with optional descendants) into bound {@code tq_org} records.
     * Business tables intentionally do not carry {@code region_id}.
     */
    public List<Map<String, Object>> resolveOrgsByRegionTargets(long tenantId, List<Map<String, Object>> targets) {
        if (targets == null || targets.isEmpty()) {
            return List.of();
        }
        List<Map<String, Object>> allRegions = jdbc.queryForList(
                "SELECT id, parent_id FROM tq_region WHERE deleted = FALSE AND tenant_id = ?", tenantId);
        Map<Long, List<Long>> childrenByParent = new HashMap<>();
        for (Map<String, Object> r : allRegions) {
            Long pid = toLong(r.get("parent_id"));
            if (pid != null) {
                childrenByParent.computeIfAbsent(pid, k -> new ArrayList<>()).add(((Number) r.get("id")).longValue());
            }
        }

        Set<Long> matchedRegionIds = new LinkedHashSet<>();
        for (Map<String, Object> t : targets) {
            if (!"REGION".equalsIgnoreCase(str(t.get("type")))) {
                continue;
            }
            Long rid = toLong(t.get("id"));
            if (rid == null) {
                continue;
            }
            boolean includeSub = !Boolean.FALSE.equals(t.get("includeSub"));
            Deque<Long> q = new ArrayDeque<>();
            q.add(rid);
            while (!q.isEmpty()) {
                Long cur = q.poll();
                if (matchedRegionIds.add(cur) && includeSub) {
                    q.addAll(childrenByParent.getOrDefault(cur, List.of()));
                }
            }
        }
        if (matchedRegionIds.isEmpty()) {
            return List.of();
        }

        List<Map<String, Object>> orgs = jdbc.queryForList(
                "SELECT id, code, name, region_id FROM tq_org WHERE deleted = FALSE AND tenant_id = ? AND region_id IS NOT NULL ORDER BY id",
                tenantId);
        List<Map<String, Object>> matched = new ArrayList<>();
        for (Map<String, Object> o : orgs) {
            Long rid = toLong(o.get("region_id"));
            if (rid != null && matchedRegionIds.contains(rid)) {
                matched.add(Map.of("id", o.get("id"), "code", o.get("code"), "name", o.get("name"), "regionId", rid));
            }
        }
        return matched;
    }

    public List<String> cascadePruneAllTenants() {
        List<Map<String, Object>> tenants = jdbc.queryForList("SELECT id FROM tq_tenant WHERE deleted = FALSE");
        List<String> affected = new ArrayList<>();
        for (Map<String, Object> t : tenants) {
            affected.addAll(cascadePruneTenant(((Number) t.get("id")).longValue()));
        }
        return affected;
    }

    @SuppressWarnings("unchecked")
    public List<String> cascadePruneTenant(long tenantId) {
        Map<String, Object> ceiling = computeTenantCeiling(tenantId);
        Set<Long> allowedMenus = (Set<Long>) ceiling.get("menuIds");
        Set<Long> allowedActions = (Set<Long>) ceiling.get("actionIds");
        Map<Long, String> maxFields = (Map<Long, String>) ceiling.get("fields");

        List<Map<String, Object>> customRoles = jdbc.queryForList(
                "SELECT id, name FROM tq_role WHERE deleted = FALSE AND tenant_id = ?", tenantId);
        List<String> affected = new ArrayList<>();
        for (Map<String, Object> r : customRoles) {
            long roleId = ((Number) r.get("id")).longValue();
            boolean touched = false;
            for (Long mid : loadDirectMenuGrants(roleId).keySet()) {
                if (!allowedMenus.contains(mid)) {
                    jdbc.update("DELETE FROM tq_role_menu_grant WHERE role_id = ? AND menu_id = ?", roleId, mid);
                    touched = true;
                }
            }
            for (Long aid : loadDirectActionGrants(roleId).keySet()) {
                if (!allowedActions.contains(aid)) {
                    jdbc.update("DELETE FROM tq_role_action_grant WHERE role_id = ? AND action_id = ?", roleId, aid);
                    touched = true;
                }
            }
            for (var fe : loadDirectFieldGrants(roleId).entrySet()) {
                String maxAcc = maxFields.getOrDefault(fe.getKey(), "HIDDEN");
                if (FIELD_ACCESS_RANK.getOrDefault(fe.getValue(), 0) > FIELD_ACCESS_RANK.getOrDefault(maxAcc, 0)) {
                    if ("HIDDEN".equals(maxAcc)) {
                        jdbc.update("DELETE FROM tq_role_field_grant WHERE role_id = ? AND field_id = ?", roleId, fe.getKey());
                    } else {
                        jdbc.update("UPDATE tq_role_field_grant SET access_level = ? WHERE role_id = ? AND field_id = ?",
                                maxAcc, roleId, fe.getKey());
                    }
                    touched = true;
                }
            }
            if (touched) {
                affected.add(str(r.get("name")));
            }
        }
        return affected;
    }

    // ==================== Resource Catalog (Full CRUD for Menus / Actions / All Fields) ====================

    public List<Map<String, Object>> listCatalogApps(TianquanRequestContext.Actor actor, boolean onlySubscribed) {
        Set<String> sub = onlySubscribed ? subscribedApps(actor.tenantId()) : null;
        List<Map<String, Object>> apps = jdbc.queryForList(
                "SELECT app_code, app_name, domain_name, default_path, status FROM tq_app ORDER BY sort_order, app_code");
        List<Map<String, Object>> menus = jdbc.queryForList(
                "SELECT id, app_code, group_name, code, name, route, super_only, sort_order FROM tq_resource_menu WHERE deleted = FALSE ORDER BY sort_order, id");
        List<Map<String, Object>> actions = jdbc.queryForList(
                "SELECT id, menu_id, code, name FROM tq_resource_action WHERE deleted = FALSE ORDER BY id");
        List<Map<String, Object>> fields = jdbc.queryForList(
                "SELECT id, menu_id, field_key, name, sensitive, default_access FROM tq_resource_field WHERE deleted = FALSE ORDER BY id");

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
            if (onlySubscribed && superOnly && !actor.superAdmin()) {
                continue;
            }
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
            if (sub != null && !sub.contains(code)) {
                continue;
            }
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

    @Transactional
    public Map<String, Object> createMenu(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String appCode = requireText(body, "appCode", "应用编码不能为空");
        String group = requireText(body, "group", "所属分组不能为空");
        String code = requireText(body, "code", "页面编码不能为空");
        String name = requireText(body, "name", "页面名称不能为空");
        String route = requireText(body, "route", "页面路由不能为空");
        boolean superOnly = Boolean.TRUE.equals(body.get("superOnly"));

        long id = insertReturningId(
                "INSERT INTO tq_resource_menu (app_code, group_name, code, name, route, super_only) VALUES (?, ?, ?, ?, ?, ?)",
                appCode, group, code, name, route, superOnly);
        opLog.record(actor, "IAM_CATALOG", appCode, "CATALOG_MENU_CREATE", "SUCCESS",
                Map.of("menuId", id, "code", code, "name", name, "route", route));
        return Map.of("id", id, "appCode", appCode, "group", group, "code", code, "name", name, "route", route);
    }

    @Transactional
    public Map<String, Object> updateMenu(TianquanRequestContext.Actor actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String group = requireText(body, "group", "所属分组不能为空");
        String code = requireText(body, "code", "页面编码不能为空");
        String name = requireText(body, "name", "页面名称不能为空");
        String route = requireText(body, "route", "页面路由不能为空");
        boolean superOnly = Boolean.TRUE.equals(body.get("superOnly"));

        int updated = jdbc.update(
                "UPDATE tq_resource_menu SET group_name = ?, code = ?, name = ?, route = ?, super_only = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                group, code, name, route, superOnly, menuId);
        if (updated == 0) {
            throw new IllegalArgumentException("页面不存在: " + menuId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_MENU_UPDATE", "SUCCESS",
                Map.of("menuId", menuId, "code", code, "name", name));
        return Map.of("id", menuId, "group", group, "code", code, "name", name, "route", route);
    }

    @Transactional
    public void deleteMenu(TianquanRequestContext.Actor actor, long menuId, String reason) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_action_grant WHERE action_id IN (SELECT id FROM tq_resource_action WHERE menu_id = ?)", menuId);
        jdbc.update("DELETE FROM tq_role_field_grant WHERE field_id IN (SELECT id FROM tq_resource_field WHERE menu_id = ?)", menuId);
        jdbc.update("DELETE FROM tq_role_menu_grant WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_action SET deleted = TRUE WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_field SET deleted = TRUE WHERE menu_id = ?", menuId);
        jdbc.update("UPDATE tq_resource_menu SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", menuId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_MENU_DELETE", "SUCCESS",
                Map.of("menuId", menuId, "reason", str(reason)));
    }

    @Transactional
    public Map<String, Object> createAction(TianquanRequestContext.Actor actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "按钮编码不能为空");
        String name = requireText(body, "name", "按钮名称不能为空");
        long id = insertReturningId(
                "INSERT INTO tq_resource_action (menu_id, code, name) VALUES (?, ?, ?)", menuId, code, name);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_CREATE", "SUCCESS",
                Map.of("menuId", menuId, "actionId", id, "code", code, "name", name));
        return Map.of("id", id, "menuId", menuId, "code", code, "name", name);
    }

    @Transactional
    public Map<String, Object> updateAction(TianquanRequestContext.Actor actor, long actionId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "按钮编码不能为空");
        String name = requireText(body, "name", "按钮名称不能为空");
        int updated = jdbc.update(
                "UPDATE tq_resource_action SET code = ?, name = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                code, name, actionId);
        if (updated == 0) {
            throw new IllegalArgumentException("按钮不存在: " + actionId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_UPDATE", "SUCCESS",
                Map.of("actionId", actionId, "code", code, "name", name));
        return Map.of("id", actionId, "code", code, "name", name);
    }

    @Transactional
    public void deleteAction(TianquanRequestContext.Actor actor, long actionId) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_action_grant WHERE action_id = ?", actionId);
        jdbc.update("UPDATE tq_resource_action SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", actionId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_ACTION_DELETE", "SUCCESS", Map.of("actionId", actionId));
    }

    @Transactional
    public Map<String, Object> createField(TianquanRequestContext.Actor actor, long menuId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String key = requireText(body, "key", "字段 Key 不能为空");
        String name = requireText(body, "name", "字段名称不能为空");
        boolean sensitive = Boolean.TRUE.equals(body.get("sensitive"));
        String defaultAccess = strOrDefault(body.get("defaultAccess"), "WRITABLE");
        long id = insertReturningId(
                "INSERT INTO tq_resource_field (menu_id, field_key, name, sensitive, default_access) VALUES (?, ?, ?, ?, ?)",
                menuId, key, name, sensitive, defaultAccess);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_CREATE", "SUCCESS",
                Map.of("menuId", menuId, "fieldId", id, "key", key, "name", name, "sensitive", sensitive));
        return Map.of("id", id, "menuId", menuId, "key", key, "name", name, "sensitive", sensitive, "defaultAccess", defaultAccess);
    }

    @Transactional
    public Map<String, Object> updateField(TianquanRequestContext.Actor actor, long fieldId, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String key = requireText(body, "key", "字段 Key 不能为空");
        String name = requireText(body, "name", "字段名称不能为空");
        boolean sensitive = Boolean.TRUE.equals(body.get("sensitive"));
        String defaultAccess = strOrDefault(body.get("defaultAccess"), "WRITABLE");
        int updated = jdbc.update(
                "UPDATE tq_resource_field SET field_key = ?, name = ?, sensitive = ?, default_access = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                key, name, sensitive, defaultAccess, fieldId);
        if (updated == 0) {
            throw new IllegalArgumentException("字段不存在: " + fieldId);
        }
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_UPDATE", "SUCCESS",
                Map.of("fieldId", fieldId, "key", key, "name", name));
        return Map.of("id", fieldId, "key", key, "name", name, "sensitive", sensitive, "defaultAccess", defaultAccess);
    }

    @Transactional
    public void deleteField(TianquanRequestContext.Actor actor, long fieldId) {
        actor.requireSuperAdmin();
        jdbc.update("DELETE FROM tq_role_field_grant WHERE field_id = ?", fieldId);
        jdbc.update("UPDATE tq_resource_field SET deleted = TRUE, update_time = CURRENT_TIMESTAMP WHERE id = ?", fieldId);
        opLog.record(actor, "IAM_CATALOG", "tianquan", "CATALOG_FIELD_DELETE", "SUCCESS", Map.of("fieldId", fieldId));
    }

    // ==================== Internal Helpers ====================

    private boolean isRoleVisible(TianquanRequestContext.Actor actor, Set<String> subApps, long tid, boolean platformAdmin, String appCode) {
        if (actor.superAdmin()) {
            if (tid == -1L) return true;
            if (tid == 0L) return subApps.contains(appCode);
            return true;
        }
        if (tid == -1L || platformAdmin) return false;
        if (tid == 0L) return subApps.contains(appCode);
        return tid == actor.tenantId();
    }

    private String originType(long tenantId, boolean platformAdmin) {
        if (tenantId == -1L || platformAdmin) return "PLATFORM";
        if (tenantId == 0L) return "PRESET";
        return "CUSTOM";
    }

    private Map<String, Object> computeTenantCeiling(long tenantId) {
        Set<String> subApps = subscribedApps(tenantId);
        List<Map<String, Object>> presetRoles = jdbc.queryForList(
                "SELECT id, app_code FROM tq_role WHERE deleted = FALSE AND tenant_id = 0 AND is_platform_admin = FALSE");
        Set<Long> menuIds = new LinkedHashSet<>();
        Set<Long> actionIds = new LinkedHashSet<>();
        Map<Long, String> fields = new LinkedHashMap<>();
        for (Map<String, Object> pr : presetRoles) {
            if (!subApps.contains(str(pr.get("app_code")))) {
                continue;
            }
            long rid = ((Number) pr.get("id")).longValue();
            menuIds.addAll(loadDirectMenuGrants(rid).keySet());
            actionIds.addAll(loadDirectActionGrants(rid).keySet());
            loadDirectFieldGrants(rid).forEach((fid, acc) -> {
                String cur = fields.get(fid);
                if (cur == null || FIELD_ACCESS_RANK.getOrDefault(acc, 0) > FIELD_ACCESS_RANK.getOrDefault(cur, 0)) {
                    fields.put(fid, acc);
                }
            });
        }
        return Map.of("menuIds", menuIds, "actionIds", actionIds, "fields", fields);
    }

    private Map<Long, Map<String, Object>> loadDirectMenuGrants(long roleId) {
        Map<Long, Map<String, Object>> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT menu_id, data_scope, scope_targets FROM tq_role_menu_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("menu_id")).longValue(),
                    Map.of("scope", strOrDefault(r.get("data_scope"), "ALL"),
                            "targets", json.parseMapList(r.get("scope_targets"))));
        }
        return map;
    }

    private Map<Long, Map<String, Object>> loadDirectActionGrants(long roleId) {
        Map<Long, Map<String, Object>> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT action_id, data_scope, scope_targets FROM tq_role_action_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("action_id")).longValue(),
                    Map.of("scope", strOrDefault(r.get("data_scope"), "FOLLOW_PAGE"),
                            "targets", json.parseMapList(r.get("scope_targets"))));
        }
        return map;
    }

    private Map<Long, String> loadDirectFieldGrants(long roleId) {
        Map<Long, String> map = new LinkedHashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(
                "SELECT field_id, access_level FROM tq_role_field_grant WHERE role_id = ?", roleId)) {
            map.put(((Number) r.get("field_id")).longValue(), strOrDefault(r.get("access_level"), "READONLY"));
        }
        return map;
    }

    public Set<Long> collectAncestorRoleIds(long roleId) {
        Map<Long, List<Long>> parentsMap = loadPairs("SELECT role_id, parent_role_id FROM tq_role_inheritance", "role_id", "parent_role_id");
        Set<Long> visited = new LinkedHashSet<>();
        Deque<Long> stack = new ArrayDeque<>(parentsMap.getOrDefault(roleId, List.of()));
        while (!stack.isEmpty()) {
            Long cur = stack.pop();
            if (cur == null || cur == roleId || !visited.add(cur)) {
                continue;
            }
            stack.addAll(parentsMap.getOrDefault(cur, List.of()));
        }
        return visited;
    }

    public boolean wouldCycle(long roleId, long candidateParentId) {
        return roleId == candidateParentId || collectAncestorRoleIds(candidateParentId).contains(roleId);
    }

    private void replaceRoleRelations(long roleId, List<Long> parentIds, List<Long> mutexIds) {
        jdbc.update("DELETE FROM tq_role_inheritance WHERE role_id = ?", roleId);
        for (Long pid : new LinkedHashSet<>(parentIds)) {
            if (pid != null && pid != roleId) {
                jdbc.update("INSERT INTO tq_role_inheritance (role_id, parent_role_id) VALUES (?, ?)", roleId, pid);
            }
        }
        jdbc.update("DELETE FROM tq_role_mutex WHERE role_id = ?", roleId);
        for (Long mid : new LinkedHashSet<>(mutexIds)) {
            if (mid != null && mid != roleId) {
                jdbc.update("INSERT INTO tq_role_mutex (role_id, mutex_role_id) VALUES (?, ?)", roleId, mid);
            }
        }
    }

    private Map<String, Object> requireRole(long roleId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, tenant_id, group_id, app_code, code, name, is_platform_admin, status, note FROM tq_role WHERE deleted = FALSE AND id = ?",
                roleId);
        if (rows.isEmpty()) {
            throw new IllegalArgumentException("角色不存在: " + roleId);
        }
        return rows.getFirst();
    }

    private Map<Long, List<Long>> loadPairs(String sql, String keyCol, String valCol) {
        Map<Long, List<Long>> map = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(sql)) {
            map.computeIfAbsent(((Number) r.get(keyCol)).longValue(), k -> new ArrayList<>())
                    .add(((Number) r.get(valCol)).longValue());
        }
        return map;
    }

    private Map<Long, Integer> loadCounts(String sql, String keyCol) {
        Map<Long, Integer> map = new HashMap<>();
        for (Map<String, Object> r : jdbc.queryForList(sql)) {
            map.put(((Number) r.get(keyCol)).longValue(), ((Number) r.get("cnt")).intValue());
        }
        return map;
    }

    private long insertReturningId(String sql, Object... args) {
        KeyHolder kh = new GeneratedKeyHolder();
        jdbc.update(con -> {
            PreparedStatement ps = con.prepareStatement(sql, new String[]{"id"});
            for (int i = 0; i < args.length; i++) {
                ps.setObject(i + 1, args[i]);
            }
            return ps;
        }, kh);
        Map<String, Object> keys = kh.getKeys();
        if (keys != null && keys.get("id") instanceof Number n) {
            return n.longValue();
        }
        Number key = kh.getKey();
        return key != null ? key.longValue() : 0L;
    }

    private static String requireText(Map<String, Object> body, String key, String err) {
        String val = str(body.get(key));
        if (val.isBlank()) throw new IllegalArgumentException(err);
        return val;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o).trim();
    }

    private static String strOrDefault(Object o, String def) {
        String s = str(o);
        return s.isBlank() ? def : s;
    }

    private static Long toLong(Object o) {
        if (o instanceof Number n) return n.longValue();
        if (o instanceof String s && !s.isBlank()) return Long.parseLong(s.trim());
        return null;
    }

    private static List<Long> toLongList(Object o) {
        if (!(o instanceof List<?> list)) return List.of();
        List<Long> out = new ArrayList<>();
        for (Object item : list) {
            Long v = toLong(item);
            if (v != null) out.add(v);
        }
        return out;
    }
}

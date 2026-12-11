package top.egon.cola.platform.tianquan.server.unified;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.support.GeneratedKeyHolder;
import org.springframework.jdbc.support.KeyHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.PreparedStatement;
import java.sql.Statement;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Unified Tianquan Directory service:
 * Tenants (with unified {@code subscribed_apps}), Regulatory Region Levels & Trees,
 * Organizations, Departments, Positions (BASIC P1-P9 / MANAGEMENT M1-M9 with occupancy guard),
 * Global Users (country-grouped identityDocs & bankCards), and Tenant Staffs (with HR lists & role binding).
 */
@Service
public class TianquanDirectoryService {

    private static final Set<String> BASIC_GRADES = Set.of("P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9");
    private static final Set<String> MGMT_GRADES = Set.of("M1", "M2", "M3", "M4", "M5", "M6", "M7", "M8", "M9");

    private final JdbcTemplate jdbc;
    private final TianquanJsonSupport json;
    private final TianquanRbacService rbac;
    private final TianquanOperationLogService opLog;

    public TianquanDirectoryService(
            JdbcTemplate jdbc,
            TianquanJsonSupport json,
            TianquanRbacService rbac,
            TianquanOperationLogService opLog
    ) {
        this.jdbc = jdbc;
        this.json = json;
        this.rbac = rbac;
        this.opLog = opLog;
    }

    // ==================== 1. Tenants ====================

    public List<Map<String, Object>> listTenants(TianquanRequestContext.Actor actor, String name, String code, String status) {
        actor.requireSuperAdmin();
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, code, name, domain, subscribed_apps, contact_name, contact_phone, status, note "
                        + "FROM tq_tenant WHERE deleted = FALSE ORDER BY id");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("domain", r.get("domain"));
            m.put("subscribedApps", json.parseStringList(r.get("subscribed_apps")));
            m.put("contactName", r.get("contact_name"));
            m.put("contactPhone", r.get("contact_phone"));
            m.put("status", r.get("status"));
            m.put("note", r.get("note"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createTenant(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String code = requireText(body, "code", "租户编码不能为空");
        String name = requireText(body, "name", "租户名称不能为空");
        List<String> apps = ensureTianquanIncluded(toStringList(body.get("subscribedApps")));
        long id = insertReturningId(
                "INSERT INTO tq_tenant (code, name, domain, subscribed_apps, contact_name, contact_phone, status, note, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                code, name, str(body.get("domain")), json.toJson(apps, "[\"tianquan\"]"),
                str(body.get("contactName")), str(body.get("contactPhone")),
                strOrDefault(body.get("status"), "ACTIVE"), str(body.get("note")), actor.userId(), actor.userId());
        // Seed default region levels & empNo rule for new tenant
        jdbc.update("INSERT INTO tq_region_level (tenant_id, level_no, level_name) VALUES (?, 1, '省 / 直辖市'), (?, 2, '地级市'), (?, 3, '区 / 县')", id, id, id);
        jdbc.update("INSERT INTO tq_emp_no_rule (tenant_id, prefix, date_format, seq_length, next_seq) VALUES (?, ?, 'YYYY', 4, 1)",
                id, code.toUpperCase().substring(0, Math.min(4, code.length())));
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_CREATE", "SUCCESS",
                Map.of("tenantId", id, "code", code, "name", name, "subscribedApps", apps));
        return Map.of("id", id, "code", code, "name", name, "subscribedApps", apps);
    }

    @Transactional
    public Map<String, Object> updateTenant(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        String name = requireText(body, "name", "租户名称不能为空");
        jdbc.update(
                "UPDATE tq_tenant SET name = ?, domain = ?, contact_name = ?, contact_phone = ?, status = ?, note = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                name, str(body.get("domain")), str(body.get("contactName")), str(body.get("contactPhone")),
                strOrDefault(body.get("status"), "ACTIVE"), str(body.get("note")), actor.userId(), id);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_UPDATE", "SUCCESS", Map.of("tenantId", id, "name", name));
        return Map.of("id", id, "name", name);
    }

    @Transactional
    public Map<String, Object> updateTenantApps(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        actor.requireSuperAdmin();
        List<String> apps = ensureTianquanIncluded(toStringList(body.get("subscribedApps")));
        jdbc.update("UPDATE tq_tenant SET subscribed_apps = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                json.toJson(apps, "[\"tianquan\"]"), actor.userId(), id);
        List<String> cascaded = rbac.cascadePruneTenant(id);
        opLog.record(actor, "IAM_TENANT", "tianquan", "TENANT_SUBSCRIPTION_UPDATE", "SUCCESS",
                Map.of("tenantId", id, "subscribedApps", apps, "cascadedRoles", cascaded));
        return Map.of("tenantId", id, "subscribedApps", apps, "cascadedRoles", cascaded);
    }

    // ==================== 2. Regulatory Region Levels & Regions ====================

    public List<Map<String, Object>> listRegionLevels(TianquanRequestContext.Actor actor) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, level_no, level_name FROM tq_region_level WHERE tenant_id = ? ORDER BY level_no",
                actor.tenantId());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            out.add(Map.of("id", r.get("id"), "levelNo", r.get("level_no"), "levelName", r.get("level_name")));
        }
        return out;
    }

    @Transactional
    public List<Map<String, Object>> saveRegionLevels(TianquanRequestContext.Actor actor, List<Map<String, Object>> levels) {
        if (levels == null || levels.isEmpty()) {
            throw new IllegalArgumentException("至少需要配置 1 个监管区划层级");
        }
        jdbc.update("DELETE FROM tq_region_level WHERE tenant_id = ?", actor.tenantId());
        int idx = 1;
        for (Map<String, Object> lvl : levels) {
            String name = requireText(lvl, "levelName", "层级名称不能为空");
            int no = lvl.get("levelNo") instanceof Number n ? n.intValue() : idx;
            jdbc.update("INSERT INTO tq_region_level (tenant_id, level_no, level_name) VALUES (?, ?, ?)",
                    actor.tenantId(), no, name);
            idx++;
        }
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_LEVELS_UPDATE", "SUCCESS",
                Map.of("count", levels.size()));
        return listRegionLevels(actor);
    }

    public List<Map<String, Object>> listRegions(TianquanRequestContext.Actor actor, String name, String code, Integer levelNo, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, parent_id, code, name, level_no, sort_order, status FROM tq_region "
                        + "WHERE deleted = FALSE AND tenant_id = ? ORDER BY level_no, sort_order, id",
                actor.tenantId());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) {
                continue;
            }
            if (levelNo != null && ((Number) r.get("level_no")).intValue() != levelNo) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("parentId", r.get("parent_id"));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("levelNo", r.get("level_no"));
            m.put("sortOrder", r.get("sort_order"));
            m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createRegion(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String code = requireText(body, "code", "区划编码不能为空");
        String name = requireText(body, "name", "区划名称不能为空");
        Long parentId = toLong(body.get("parentId"));
        int levelNo = 1;
        if (parentId != null) {
            Integer parentLvl = jdbc.queryForObject(
                    "SELECT level_no FROM tq_region WHERE deleted = FALSE AND tenant_id = ? AND id = ?",
                    Integer.class, actor.tenantId(), parentId);
            levelNo = (parentLvl == null ? 0 : parentLvl) + 1;
        }
        long id = insertReturningId(
                "INSERT INTO tq_region (tenant_id, parent_id, code, name, level_no, sort_order, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), parentId, code, name, levelNo,
                body.get("sortOrder") instanceof Number n ? n.intValue() : 0,
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_CREATE", "SUCCESS",
                Map.of("regionId", id, "code", code, "name", name, "levelNo", levelNo));
        return Map.of("id", id, "code", code, "name", name, "levelNo", levelNo);
    }

    @Transactional
    public Map<String, Object> updateRegion(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String code = requireText(body, "code", "区划编码不能为空");
        String name = requireText(body, "name", "区划名称不能为空");
        Long parentId = toLong(body.get("parentId"));
        if (parentId != null && parentId == id) {
            throw new IllegalArgumentException("上级区划不能是自己");
        }
        jdbc.update(
                "UPDATE tq_region SET parent_id = ?, code = ?, name = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                parentId, code, name, strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_UPDATE", "SUCCESS", Map.of("regionId", id, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Transactional
    public void deleteRegion(TianquanRequestContext.Actor actor, long id) {
        Integer children = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_region WHERE deleted = FALSE AND tenant_id = ? AND parent_id = ?",
                Integer.class, actor.tenantId(), id);
        if (children != null && children > 0) {
            throw new IllegalStateException("该区划存在下级区划，无法删除");
        }
        Integer orgs = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_org WHERE deleted = FALSE AND tenant_id = ? AND region_id = ?",
                Integer.class, actor.tenantId(), id);
        if (orgs != null && orgs > 0) {
            throw new IllegalStateException("该区划已关联 " + orgs + " 个组织，无法删除");
        }
        jdbc.update("UPDATE tq_region SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_REGION", "tianquan", "REGION_DELETE", "SUCCESS", Map.of("regionId", id));
    }

    // ==================== 3. Organizations (No validFrom/validTo) ====================

    public List<Map<String, Object>> listOrganizations(TianquanRequestContext.Actor actor, String name, String code, Long regionId, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT o.id, o.parent_id, o.region_id, r.name AS region_name, o.code, o.name, "
                        + "o.legal_rep, o.credit_code, o.contact_name, o.contact_phone, o.address, o.status "
                        + "FROM tq_org o LEFT JOIN tq_region r ON r.id = o.region_id "
                        + "WHERE o.deleted = FALSE AND o.tenant_id = ? ORDER BY o.id",
                actor.tenantId());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) {
                continue;
            }
            if (regionId != null && !regionId.equals(toLong(r.get("region_id")))) {
                continue;
            }
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("parentId", r.get("parent_id"));
            m.put("regionId", r.get("region_id"));
            m.put("regionName", r.get("region_name"));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("legalRep", r.get("legal_rep"));
            m.put("creditCode", r.get("credit_code"));
            m.put("contactName", r.get("contact_name"));
            m.put("contactPhone", r.get("contact_phone"));
            m.put("address", r.get("address"));
            m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createOrganization(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String code = requireText(body, "code", "组织编码不能为空");
        String name = requireText(body, "name", "组织名称不能为空");
        long id = insertReturningId(
                "INSERT INTO tq_org (tenant_id, parent_id, region_id, code, name, legal_rep, credit_code, contact_name, contact_phone, address, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), toLong(body.get("parentId")), toLong(body.get("regionId")),
                code, name, str(body.get("legalRep")), str(body.get("creditCode")),
                str(body.get("contactName")), str(body.get("contactPhone")), str(body.get("address")),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_CREATE", "SUCCESS", Map.of("orgId", id, "code", code, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Transactional
    public Map<String, Object> updateOrganization(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String code = requireText(body, "code", "组织编码不能为空");
        String name = requireText(body, "name", "组织名称不能为空");
        jdbc.update(
                "UPDATE tq_org SET parent_id = ?, region_id = ?, code = ?, name = ?, legal_rep = ?, credit_code = ?, "
                        + "contact_name = ?, contact_phone = ?, address = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                toLong(body.get("parentId")), toLong(body.get("regionId")), code, name,
                str(body.get("legalRep")), str(body.get("creditCode")), str(body.get("contactName")),
                str(body.get("contactPhone")), str(body.get("address")), strOrDefault(body.get("status"), "ACTIVE"),
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_UPDATE", "SUCCESS", Map.of("orgId", id, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Transactional
    public void deleteOrganization(TianquanRequestContext.Actor actor, long id) {
        Integer depts = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_dept WHERE deleted = FALSE AND tenant_id = ? AND org_id = ?",
                Integer.class, actor.tenantId(), id);
        if (depts != null && depts > 0) {
            throw new IllegalStateException("该组织下仍存在 " + depts + " 个部门，无法删除");
        }
        jdbc.update("UPDATE tq_org SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_ORG", "tianquan", "ORG_DELETE", "SUCCESS", Map.of("orgId", id));
    }

    // ==================== 4. Departments (No costCenter) ====================

    public List<Map<String, Object>> listDepartments(TianquanRequestContext.Actor actor, Long orgId, String name, String code, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT d.id, d.org_id, o.name AS org_name, d.parent_id, d.code, d.name, d.manager_staff_id, s.name AS manager_name, d.status "
                        + "FROM tq_dept d LEFT JOIN tq_org o ON o.id = d.org_id LEFT JOIN tq_staff s ON s.id = d.manager_staff_id "
                        + "WHERE d.deleted = FALSE AND d.tenant_id = ? ORDER BY d.org_id, d.id",
                actor.tenantId());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (orgId != null && !orgId.equals(toLong(r.get("org_id")))) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code) || !matchesExact(r.get("status"), status)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("orgId", r.get("org_id"));
            m.put("orgName", r.get("org_name"));
            m.put("parentId", r.get("parent_id"));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("managerStaffId", r.get("manager_staff_id"));
            m.put("managerName", r.get("manager_name"));
            m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createDepartment(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        Long orgId = toLong(body.get("orgId"));
        if (orgId == null) throw new IllegalArgumentException("所属组织不能为空");
        String code = requireText(body, "code", "部门编码不能为空");
        String name = requireText(body, "name", "部门名称不能为空");
        long id = insertReturningId(
                "INSERT INTO tq_dept (tenant_id, org_id, parent_id, code, name, manager_staff_id, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), orgId, toLong(body.get("parentId")), code, name,
                toLong(body.get("managerStaffId")), strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_CREATE", "SUCCESS", Map.of("deptId", id, "orgId", orgId, "code", code, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Transactional
    public Map<String, Object> updateDepartment(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String code = requireText(body, "code", "部门编码不能为空");
        String name = requireText(body, "name", "部门名称不能为空");
        jdbc.update(
                "UPDATE tq_dept SET org_id = COALESCE(?, org_id), parent_id = ?, code = ?, name = ?, manager_staff_id = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                toLong(body.get("orgId")), toLong(body.get("parentId")), code, name,
                toLong(body.get("managerStaffId")), strOrDefault(body.get("status"), "ACTIVE"),
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_UPDATE", "SUCCESS", Map.of("deptId", id, "name", name));
        return Map.of("id", id, "code", code, "name", name);
    }

    @Transactional
    public void deleteDepartment(TianquanRequestContext.Actor actor, long id) {
        Integer children = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_dept WHERE deleted = FALSE AND tenant_id = ? AND parent_id = ?",
                Integer.class, actor.tenantId(), id);
        if (children != null && children > 0) throw new IllegalStateException("该部门存在子部门，无法删除");
        Integer staffs = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND dept_id = ? AND status = 'ACTIVE'",
                Integer.class, actor.tenantId(), id);
        if (staffs != null && staffs > 0) throw new IllegalStateException("该部门仍有在职职员，无法删除");
        jdbc.update("UPDATE tq_dept SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_DEPT", "tianquan", "DEPT_DELETE", "SUCCESS", Map.of("deptId", id));
    }

    // ==================== 5. Positions (BASIC P1-P9 / MANAGEMENT M1-M9 + Occupancy Guard) ====================

    public List<Map<String, Object>> listPositions(TianquanRequestContext.Actor actor, Long deptId, String name, String code, String sequence, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT p.id, p.dept_id, d.name AS dept_name, p.code, p.name, p.sequence, p.grade, p.status, "
                        + "(SELECT COUNT(*) FROM tq_staff s WHERE s.deleted = FALSE AND s.status = 'ACTIVE' AND s.position_id = p.id) AS active_staff_count "
                        + "FROM tq_position p LEFT JOIN tq_dept d ON d.id = p.dept_id "
                        + "WHERE p.deleted = FALSE AND p.tenant_id = ? ORDER BY p.id",
                actor.tenantId());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (deptId != null && !deptId.equals(toLong(r.get("dept_id")))) continue;
            if (!matches(r.get("name"), name) || !matches(r.get("code"), code)
                    || !matchesExact(r.get("sequence"), sequence) || !matchesExact(r.get("status"), status)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("deptId", r.get("dept_id"));
            m.put("deptName", r.get("dept_name"));
            m.put("code", r.get("code"));
            m.put("name", r.get("name"));
            m.put("sequence", r.get("sequence"));
            m.put("grade", r.get("grade"));
            m.put("status", r.get("status"));
            m.put("activeStaffCount", r.get("active_staff_count"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createPosition(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String code = requireText(body, "code", "岗位编码不能为空");
        String name = requireText(body, "name", "岗位名称不能为空");
        String sequence = strOrDefault(body.get("sequence"), "BASIC");
        String grade = strOrDefault(body.get("grade"), "BASIC".equals(sequence) ? "P5" : "M1");
        validateSequenceGrade(sequence, grade);
        long id = insertReturningId(
                "INSERT INTO tq_position (tenant_id, dept_id, code, name, sequence, grade, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), toLong(body.get("deptId")), code, name, sequence, grade,
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_CREATE", "SUCCESS",
                Map.of("positionId", id, "code", code, "name", name, "sequence", sequence, "grade", grade));
        return Map.of("id", id, "code", code, "name", name, "sequence", sequence, "grade", grade);
    }

    @Transactional
    public Map<String, Object> updatePosition(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String code = requireText(body, "code", "岗位编码不能为空");
        String name = requireText(body, "name", "岗位名称不能为空");
        String sequence = strOrDefault(body.get("sequence"), "BASIC");
        String grade = strOrDefault(body.get("grade"), "BASIC".equals(sequence) ? "P5" : "M1");
        String status = strOrDefault(body.get("status"), "ACTIVE");
        validateSequenceGrade(sequence, grade);
        if ("DISABLED".equalsIgnoreCase(status)) {
            assertPositionNotOccupied(actor.tenantId(), id, "停用");
        }
        jdbc.update(
                "UPDATE tq_position SET dept_id = ?, code = ?, name = ?, sequence = ?, grade = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                toLong(body.get("deptId")), code, name, sequence, grade, status, actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_UPDATE", "SUCCESS",
                Map.of("positionId", id, "name", name, "status", status));
        return Map.of("id", id, "code", code, "name", name, "status", status);
    }

    @Transactional
    public void deletePosition(TianquanRequestContext.Actor actor, long id) {
        assertPositionNotOccupied(actor.tenantId(), id, "删除");
        jdbc.update("UPDATE tq_position SET deleted = TRUE, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND tenant_id = ?",
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_POSITION", "tianquan", "POSITION_DELETE", "SUCCESS", Map.of("positionId", id));
    }

    private void assertPositionNotOccupied(long tenantId, long positionId, String verb) {
        Integer primaryCnt = jdbc.queryForObject(
                "SELECT COUNT(*) FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND status = 'ACTIVE' AND position_id = ?",
                Integer.class, tenantId, positionId);
        if (primaryCnt != null && primaryCnt > 0) {
            throw new IllegalStateException("无法" + verb + "岗位：当前仍有 " + primaryCnt + " 名在职职员担任此岗位");
        }
        // Also check extra_position_ids
        List<Map<String, Object>> staffs = jdbc.queryForList(
                "SELECT extra_position_ids FROM tq_staff WHERE deleted = FALSE AND tenant_id = ? AND status = 'ACTIVE'", tenantId);
        for (Map<String, Object> s : staffs) {
            if (json.parseLongList(s.get("extra_position_ids")).contains(positionId)) {
                throw new IllegalStateException("无法" + verb + "岗位：仍有在职职员兼任此岗位");
            }
        }
    }

    private void validateSequenceGrade(String sequence, String grade) {
        if ("BASIC".equals(sequence) && !BASIC_GRADES.contains(grade)) {
            throw new IllegalArgumentException("基本序列职级必须为 P1 - P9");
        }
        if ("MANAGEMENT".equals(sequence) && !MGMT_GRADES.contains(grade)) {
            throw new IllegalArgumentException("管理序列职级必须为 M1 - M9（一般自 P6 起迈入管理序列）");
        }
    }

    // ==================== 6. Global Users (Country-Grouped identityDocs + bankCards) ====================

    public List<Map<String, Object>> listUsers(TianquanRequestContext.Actor actor, String username, String realName, String mobile, String email, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT id, username, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards, status "
                        + "FROM tq_user WHERE deleted = FALSE ORDER BY id");
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (!matches(r.get("username"), username) || !matches(r.get("real_name"), realName)
                    || !matches(r.get("mobile"), mobile) || !matches(r.get("email"), email)
                    || !matchesExact(r.get("status"), status)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.get("id"));
            m.put("username", r.get("username"));
            m.put("realName", r.get("real_name"));
            m.put("avatarUrl", r.get("avatar_url"));
            m.put("gender", r.get("gender"));
            m.put("ethnicity", r.get("ethnicity"));
            m.put("email", r.get("email"));
            m.put("mobile", r.get("mobile"));
            m.put("identityDocs", json.parseMapList(r.get("identity_docs")));
            m.put("bankCards", json.parseMapList(r.get("bank_cards")));
            m.put("status", r.get("status"));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createUser(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String username = requireText(body, "username", "登录账号不能为空");
        String realName = requireText(body, "realName", "真实姓名不能为空");
        long id = insertReturningId(
                "INSERT INTO tq_user (username, password_hash, real_name, avatar_url, gender, ethnicity, email, mobile, identity_docs, bank_cards, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                username, "{noop}" + strOrDefault(body.get("password"), "ChangeMe@2026"),
                realName, str(body.get("avatarUrl")), strOrDefault(body.get("gender"), "UNDISCLOSED"),
                str(body.get("ethnicity")), str(body.get("email")), str(body.get("mobile")),
                json.toJson(body.get("identityDocs"), "[]"), json.toJson(body.get("bankCards"), "[]"),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), actor.userId());
        opLog.record(actor, "IAM_USER", "tianquan", "USER_CREATE", "SUCCESS",
                Map.of("userId", id, "username", username, "realName", realName));
        return Map.of("id", id, "username", username, "realName", realName);
    }

    @Transactional
    public Map<String, Object> updateUser(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String realName = requireText(body, "realName", "真实姓名不能为空");
        jdbc.update(
                "UPDATE tq_user SET real_name = ?, avatar_url = ?, gender = ?, ethnicity = ?, email = ?, mobile = ?, "
                        + "identity_docs = ?, bank_cards = ?, status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND deleted = FALSE",
                realName, str(body.get("avatarUrl")), strOrDefault(body.get("gender"), "UNDISCLOSED"),
                str(body.get("ethnicity")), str(body.get("email")), str(body.get("mobile")),
                json.toJson(body.get("identityDocs"), "[]"), json.toJson(body.get("bankCards"), "[]"),
                strOrDefault(body.get("status"), "ACTIVE"), actor.userId(), id);
        opLog.record(actor, "IAM_USER", "tianquan", "USER_UPDATE", "SUCCESS", Map.of("userId", id, "realName", realName));
        return Map.of("id", id, "realName", realName);
    }

    @Transactional
    public void updateUserStatus(TianquanRequestContext.Actor actor, long id, String status, String reason) {
        jdbc.update("UPDATE tq_user SET status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP WHERE id = ? AND deleted = FALSE",
                status, actor.userId(), id);
        opLog.record(actor, "IAM_USER", "tianquan", "USER_STATUS_CHANGE", "SUCCESS",
                Map.of("userId", id, "status", status, "reason", str(reason)));
    }

    // ==================== 7. Tenant Staffs (Independent from User + HR Lists + Role Binding) ====================

    public List<Map<String, Object>> listStaffs(
            TianquanRequestContext.Actor actor, Long orgId, Long deptId, String empNo, String name, String status) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT s.id, s.user_id, u.username, s.emp_no, s.name, s.org_id, o.name AS org_name, "
                        + "s.dept_id, d.name AS dept_name, s.extra_dept_ids, s.position_id, p.name AS position_name, "
                        + "s.extra_position_ids, s.hire_date, s.leave_date, s.bio, s.work_experiences, "
                        + "s.education_experiences, s.resumes, s.status "
                        + "FROM tq_staff s "
                        + "LEFT JOIN tq_user u ON u.id = s.user_id "
                        + "LEFT JOIN tq_org o ON o.id = s.org_id "
                        + "LEFT JOIN tq_dept d ON d.id = s.dept_id "
                        + "LEFT JOIN tq_position p ON p.id = s.position_id "
                        + "WHERE s.deleted = FALSE AND s.tenant_id = ? ORDER BY s.id",
                actor.tenantId());

        // Load staff roles with friendly role names
        Map<Long, List<Map<String, Object>>> rolesByStaff = new HashMap<>();
        for (Map<String, Object> sr : jdbc.queryForList(
                "SELECT sr.staff_id, r.id AS role_id, r.code, r.name FROM tq_staff_role sr "
                        + "JOIN tq_role r ON r.id = sr.role_id WHERE sr.tenant_id = ? AND r.deleted = FALSE ORDER BY r.id",
                actor.tenantId())) {
            rolesByStaff.computeIfAbsent(((Number) sr.get("staff_id")).longValue(), k -> new ArrayList<>())
                    .add(Map.of("id", sr.get("role_id"), "code", sr.get("code"), "name", sr.get("name")));
        }

        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            if (orgId != null && !orgId.equals(toLong(r.get("org_id")))) continue;
            if (deptId != null && !deptId.equals(toLong(r.get("dept_id")))) continue;
            if (!matches(r.get("emp_no"), empNo) || !matches(r.get("name"), name) || !matchesExact(r.get("status"), status)) continue;
            long sid = ((Number) r.get("id")).longValue();
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", sid);
            m.put("userId", r.get("user_id"));
            m.put("username", r.get("username"));
            m.put("empNo", r.get("emp_no"));
            m.put("name", r.get("name"));
            m.put("orgId", r.get("org_id"));
            m.put("orgName", r.get("org_name"));
            m.put("deptId", r.get("dept_id"));
            m.put("deptName", r.get("dept_name"));
            m.put("extraDeptIds", json.parseLongList(r.get("extra_dept_ids")));
            m.put("positionId", r.get("position_id"));
            m.put("positionName", r.get("position_name"));
            m.put("extraPositionIds", json.parseLongList(r.get("extra_position_ids")));
            m.put("hireDate", r.get("hire_date"));
            m.put("leaveDate", r.get("leave_date"));
            m.put("bio", r.get("bio"));
            m.put("workExperiences", json.parseMapList(r.get("work_experiences")));
            m.put("educationExperiences", json.parseMapList(r.get("education_experiences")));
            m.put("resumes", json.parseMapList(r.get("resumes")));
            m.put("status", r.get("status"));
            m.put("roles", rolesByStaff.getOrDefault(sid, List.of()));
            out.add(m);
        }
        return out;
    }

    @Transactional
    public Map<String, Object> createStaff(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        Long userId = toLong(body.get("userId"));
        if (userId == null) throw new IllegalArgumentException("必须关联一个全局用户");
        String name = requireText(body, "name", "职员姓名不能为空");
        String empNo = str(body.get("empNo"));
        if (empNo.isBlank()) {
            empNo = allocateNextEmpNo(actor.tenantId());
        }
        long id = insertReturningId(
                "INSERT INTO tq_staff (tenant_id, user_id, emp_no, name, org_id, dept_id, extra_dept_ids, position_id, extra_position_ids, "
                        + "hire_date, leave_date, bio, work_experiences, education_experiences, resumes, status, create_user, update_user) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                actor.tenantId(), userId, empNo, name,
                toLong(body.get("orgId")), toLong(body.get("deptId")), json.toJson(body.get("extraDeptIds"), "[]"),
                toLong(body.get("positionId")), json.toJson(body.get("extraPositionIds"), "[]"),
                str(body.get("hireDate")), str(body.get("leaveDate")), str(body.get("bio")),
                json.toJson(body.get("workExperiences"), "[]"), json.toJson(body.get("educationExperiences"), "[]"),
                json.toJson(body.get("resumes"), "[]"), strOrDefault(body.get("status"), "ACTIVE"),
                actor.userId(), actor.userId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_CREATE", "SUCCESS",
                Map.of("staffId", id, "userId", userId, "empNo", empNo, "name", name));
        return Map.of("id", id, "empNo", empNo, "name", name);
    }

    @Transactional
    public Map<String, Object> updateStaff(TianquanRequestContext.Actor actor, long id, Map<String, Object> body) {
        String name = requireText(body, "name", "职员姓名不能为空");
        jdbc.update(
                "UPDATE tq_staff SET name = ?, org_id = ?, dept_id = ?, extra_dept_ids = ?, position_id = ?, extra_position_ids = ?, "
                        + "hire_date = ?, leave_date = ?, bio = ?, work_experiences = ?, education_experiences = ?, resumes = ?, "
                        + "status = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                name, toLong(body.get("orgId")), toLong(body.get("deptId")), json.toJson(body.get("extraDeptIds"), "[]"),
                toLong(body.get("positionId")), json.toJson(body.get("extraPositionIds"), "[]"),
                str(body.get("hireDate")), str(body.get("leaveDate")), str(body.get("bio")),
                json.toJson(body.get("workExperiences"), "[]"), json.toJson(body.get("educationExperiences"), "[]"),
                json.toJson(body.get("resumes"), "[]"), strOrDefault(body.get("status"), "ACTIVE"),
                actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_UPDATE", "SUCCESS", Map.of("staffId", id, "name", name));
        return Map.of("id", id, "name", name);
    }

    @Transactional
    public void archiveStaff(TianquanRequestContext.Actor actor, long id, String leaveDate, String reason) {
        String effLeave = (leaveDate == null || leaveDate.isBlank()) ? LocalDate.now().toString() : leaveDate.trim();
        jdbc.update("UPDATE tq_staff SET status = 'ARCHIVED', leave_date = ?, update_user = ?, update_time = CURRENT_TIMESTAMP "
                        + "WHERE id = ? AND tenant_id = ? AND deleted = FALSE",
                effLeave, actor.userId(), id, actor.tenantId());
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_ARCHIVE", "SUCCESS",
                Map.of("staffId", id, "leaveDate", effLeave, "reason", str(reason)));
    }

    @Transactional
    public Map<String, Object> bindStaffRoles(TianquanRequestContext.Actor actor, long staffId, List<Long> roleIds, String reason) {
        Set<Long> uniqueIds = new LinkedHashSet<>(roleIds == null ? List.of() : roleIds);
        // Validate visibility & RBAC3 mutex constraints
        for (Long rid : uniqueIds) {
            List<Map<String, Object>> rr = jdbc.queryForList(
                    "SELECT id, tenant_id, name, is_platform_admin FROM tq_role WHERE deleted = FALSE AND id = ?", rid);
            if (rr.isEmpty()) throw new IllegalArgumentException("角色不存在: " + rid);
            long rTid = ((Number) rr.getFirst().get("tenant_id")).longValue();
            boolean plat = Boolean.TRUE.equals(rr.getFirst().get("is_platform_admin"));
            if (!actor.superAdmin() && (rTid == -1L || plat || (rTid > 0 && rTid != actor.tenantId()))) {
                throw new SecurityException("无权分配该角色: " + rr.getFirst().get("name"));
            }
        }
        // Check mutex pairs
        for (Long rid : uniqueIds) {
            List<Map<String, Object>> mutexes = jdbc.queryForList(
                    "SELECT m.mutex_role_id, r1.name AS n1, r2.name AS n2 FROM tq_role_mutex m "
                            + "JOIN tq_role r1 ON r1.id = m.role_id JOIN tq_role r2 ON r2.id = m.mutex_role_id "
                            + "WHERE m.role_id = ?", rid);
            for (Map<String, Object> mx : mutexes) {
                long otherId = ((Number) mx.get("mutex_role_id")).longValue();
                if (uniqueIds.contains(otherId)) {
                    throw new IllegalStateException("角色互斥冲突：不能同时绑定「" + mx.get("n1") + "」与「" + mx.get("n2") + "」");
                }
            }
        }
        jdbc.update("DELETE FROM tq_staff_role WHERE staff_id = ? AND tenant_id = ?", staffId, actor.tenantId());
        for (Long rid : uniqueIds) {
            jdbc.update("INSERT INTO tq_staff_role (tenant_id, staff_id, role_id) VALUES (?, ?, ?)",
                    actor.tenantId(), staffId, rid);
        }
        opLog.record(actor, "IAM_STAFF", "tianquan", "STAFF_ROLE_BIND", "SUCCESS",
                Map.of("staffId", staffId, "roleIds", uniqueIds, "reason", str(reason)));
        return Map.of("staffId", staffId, "roleIds", uniqueIds);
    }

    public Map<String, Object> getEmpNoRule(TianquanRequestContext.Actor actor) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT prefix, date_format, seq_length, next_seq FROM tq_emp_no_rule WHERE tenant_id = ?", actor.tenantId());
        if (rows.isEmpty()) {
            return Map.of("prefix", "EMP", "dateFormat", "YYYY", "seqLength", 4, "nextSeq", 1,
                    "preview", formatEmpNo("EMP", "YYYY", 4, 1));
        }
        Map<String, Object> r = rows.getFirst();
        String prefix = str(r.get("prefix"));
        String df = str(r.get("date_format"));
        int len = ((Number) r.get("seq_length")).intValue();
        int seq = ((Number) r.get("next_seq")).intValue();
        return Map.of("prefix", prefix, "dateFormat", df, "seqLength", len, "nextSeq", seq,
                "preview", formatEmpNo(prefix, df, len, seq));
    }

    @Transactional
    public Map<String, Object> saveEmpNoRule(TianquanRequestContext.Actor actor, Map<String, Object> body) {
        String prefix = strOrDefault(body.get("prefix"), "EMP");
        String df = strOrDefault(body.get("dateFormat"), "YYYY");
        int len = body.get("seqLength") instanceof Number n ? Math.max(2, Math.min(8, n.intValue())) : 4;
        int nextSeq = body.get("nextSeq") instanceof Number n ? Math.max(1, n.intValue()) : 1;
        int updated = jdbc.update(
                "UPDATE tq_emp_no_rule SET prefix = ?, date_format = ?, seq_length = ?, next_seq = ?, update_time = CURRENT_TIMESTAMP WHERE tenant_id = ?",
                prefix, df, len, nextSeq, actor.tenantId());
        if (updated == 0) {
            jdbc.update("INSERT INTO tq_emp_no_rule (tenant_id, prefix, date_format, seq_length, next_seq) VALUES (?, ?, ?, ?, ?)",
                    actor.tenantId(), prefix, df, len, nextSeq);
        }
        opLog.record(actor, "IAM_STAFF", "tianquan", "EMP_NO_RULE_UPDATE", "SUCCESS",
                Map.of("prefix", prefix, "dateFormat", df, "seqLength", len, "nextSeq", nextSeq));
        return getEmpNoRule(actor);
    }

    private String allocateNextEmpNo(long tenantId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT prefix, date_format, seq_length, next_seq FROM tq_emp_no_rule WHERE tenant_id = ?", tenantId);
        if (rows.isEmpty()) {
            return formatEmpNo("EMP", "YYYY", 4, 1);
        }
        Map<String, Object> r = rows.getFirst();
        int seq = ((Number) r.get("next_seq")).intValue();
        jdbc.update("UPDATE tq_emp_no_rule SET next_seq = next_seq + 1, update_time = CURRENT_TIMESTAMP WHERE tenant_id = ?", tenantId);
        return formatEmpNo(str(r.get("prefix")), str(r.get("date_format")), ((Number) r.get("seq_length")).intValue(), seq);
    }

    private String formatEmpNo(String prefix, String dateFormat, int seqLength, int nextSeq) {
        String datePart = "";
        if ("YYYY".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyy"));
        else if ("YYYYMM".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyyMM"));
        else if ("YYYYMMDD".equals(dateFormat)) datePart = LocalDate.now().format(DateTimeFormatter.ofPattern("yyyyMMdd"));
        return prefix + datePart + String.format("%0" + seqLength + "d", nextSeq);
    }

    // ==================== Utilities ====================

    private List<String> ensureTianquanIncluded(List<String> apps) {
        Set<String> set = new LinkedHashSet<>();
        set.add("tianquan");
        set.addAll(apps);
        return new ArrayList<>(set);
    }

    private long insertReturningId(String sql, Object... args) {
        KeyHolder kh = new GeneratedKeyHolder();
        jdbc.update(con -> {
            PreparedStatement ps = con.prepareStatement(sql, new String[]{"id"});
            for (int i = 0; i < args.length; i++) ps.setObject(i + 1, args[i]);
            return ps;
        }, kh);
        Map<String, Object> keys = kh.getKeys();
        if (keys != null && keys.get("id") instanceof Number n) return n.longValue();
        Number key = kh.getKey();
        return key != null ? key.longValue() : 0L;
    }

    private static boolean matches(Object value, String filter) {
        if (filter == null || filter.isBlank()) return true;
        return str(value).toLowerCase().contains(filter.trim().toLowerCase());
    }

    private static boolean matchesExact(Object value, String filter) {
        if (filter == null || filter.isBlank()) return true;
        return str(value).equalsIgnoreCase(filter.trim());
    }

    private static String requireText(Map<String, Object> body, String key, String err) {
        String v = str(body.get(key));
        if (v.isBlank()) throw new IllegalArgumentException(err);
        return v;
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o).trim(); }
    private static String strOrDefault(Object o, String def) { String s = str(o); return s.isBlank() ? def : s; }
    private static Long toLong(Object o) {
        if (o instanceof Number n) return n.longValue();
        if (o instanceof String s && !s.isBlank()) return Long.parseLong(s.trim());
        return null;
    }
    private static List<String> toStringList(Object o) {
        if (!(o instanceof List<?> l)) return List.of();
        List<String> out = new ArrayList<>();
        for (Object x : l) if (x != null && !String.valueOf(x).isBlank()) out.add(String.valueOf(x).trim());
        return out;
    }
}

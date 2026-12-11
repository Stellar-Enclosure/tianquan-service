package top.egon.cola.platform.tianquan.server.unified;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanDirectoryController {

    private final TianquanRequestContext ctx;
    private final TianquanDirectoryService service;

    public TianquanDirectoryController(TianquanRequestContext ctx, TianquanDirectoryService service) {
        this.ctx = ctx;
        this.service = service;
    }

    // ---- Tenants ----
    @GetMapping("/tenants")
    public TianquanApiResponse<List<Map<String, Object>>> listTenants(
            @RequestParam(required = false) String name, @RequestParam(required = false) String code,
            @RequestParam(required = false) String status, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listTenants(ctx.resolve(auth, req), name, code, status));
    }

    @PostMapping("/tenants")
    public TianquanApiResponse<Map<String, Object>> createTenant(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createTenant(ctx.resolve(auth, req), body));
    }

    @PutMapping("/tenants/{id}")
    public TianquanApiResponse<Map<String, Object>> updateTenant(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateTenant(ctx.resolve(auth, req), id, body));
    }

    @PutMapping("/tenants/{id}/apps")
    public TianquanApiResponse<Map<String, Object>> updateTenantApps(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateTenantApps(ctx.resolve(auth, req), id, body));
    }

    // ---- Region Levels & Regions ----
    @GetMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> listRegionLevels(Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listRegionLevels(ctx.resolve(auth, req)));
    }

    @PutMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> saveRegionLevels(
            @RequestBody List<Map<String, Object>> levels, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.saveRegionLevels(ctx.resolve(auth, req), levels));
    }

    @GetMapping("/regions")
    public TianquanApiResponse<List<Map<String, Object>>> listRegions(
            @RequestParam(required = false) String name, @RequestParam(required = false) String code,
            @RequestParam(required = false) Integer levelNo, @RequestParam(required = false) String status,
            Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listRegions(ctx.resolve(auth, req), name, code, levelNo, status));
    }

    @PostMapping("/regions")
    public TianquanApiResponse<Map<String, Object>> createRegion(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createRegion(ctx.resolve(auth, req), body));
    }

    @PutMapping("/regions/{id}")
    public TianquanApiResponse<Map<String, Object>> updateRegion(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateRegion(ctx.resolve(auth, req), id, body));
    }

    @DeleteMapping("/regions/{id}")
    public TianquanApiResponse<Void> deleteRegion(@PathVariable long id, Authentication auth, HttpServletRequest req) {
        service.deleteRegion(ctx.resolve(auth, req), id);
        return TianquanApiResponse.ok("区划已删除", null);
    }

    // ---- Organizations ----
    @GetMapping("/organizations")
    public TianquanApiResponse<List<Map<String, Object>>> listOrganizations(
            @RequestParam(required = false) String name, @RequestParam(required = false) String code,
            @RequestParam(required = false) Long regionId, @RequestParam(required = false) String status,
            Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listOrganizations(ctx.resolve(auth, req), name, code, regionId, status));
    }

    @PostMapping("/organizations")
    public TianquanApiResponse<Map<String, Object>> createOrganization(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createOrganization(ctx.resolve(auth, req), body));
    }

    @PutMapping("/organizations/{id}")
    public TianquanApiResponse<Map<String, Object>> updateOrganization(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateOrganization(ctx.resolve(auth, req), id, body));
    }

    @DeleteMapping("/organizations/{id}")
    public TianquanApiResponse<Void> deleteOrganization(@PathVariable long id, Authentication auth, HttpServletRequest req) {
        service.deleteOrganization(ctx.resolve(auth, req), id);
        return TianquanApiResponse.ok("组织已删除", null);
    }

    // ---- Departments ----
    @GetMapping("/departments")
    public TianquanApiResponse<List<Map<String, Object>>> listDepartments(
            @RequestParam(required = false) Long orgId, @RequestParam(required = false) String name,
            @RequestParam(required = false) String code, @RequestParam(required = false) String status,
            Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listDepartments(ctx.resolve(auth, req), orgId, name, code, status));
    }

    @PostMapping("/departments")
    public TianquanApiResponse<Map<String, Object>> createDepartment(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createDepartment(ctx.resolve(auth, req), body));
    }

    @PutMapping("/departments/{id}")
    public TianquanApiResponse<Map<String, Object>> updateDepartment(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateDepartment(ctx.resolve(auth, req), id, body));
    }

    @DeleteMapping("/departments/{id}")
    public TianquanApiResponse<Void> deleteDepartment(@PathVariable long id, Authentication auth, HttpServletRequest req) {
        service.deleteDepartment(ctx.resolve(auth, req), id);
        return TianquanApiResponse.ok("部门已删除", null);
    }

    // ---- Positions ----
    @GetMapping("/positions")
    public TianquanApiResponse<List<Map<String, Object>>> listPositions(
            @RequestParam(required = false) Long deptId, @RequestParam(required = false) String name,
            @RequestParam(required = false) String code, @RequestParam(required = false) String sequence,
            @RequestParam(required = false) String status, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listPositions(ctx.resolve(auth, req), deptId, name, code, sequence, status));
    }

    @PostMapping("/positions")
    public TianquanApiResponse<Map<String, Object>> createPosition(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createPosition(ctx.resolve(auth, req), body));
    }

    @PutMapping("/positions/{id}")
    public TianquanApiResponse<Map<String, Object>> updatePosition(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updatePosition(ctx.resolve(auth, req), id, body));
    }

    @DeleteMapping("/positions/{id}")
    public TianquanApiResponse<Void> deletePosition(@PathVariable long id, Authentication auth, HttpServletRequest req) {
        service.deletePosition(ctx.resolve(auth, req), id);
        return TianquanApiResponse.ok("岗位已删除", null);
    }

    // ---- Global Users ----
    @GetMapping("/users")
    public TianquanApiResponse<List<Map<String, Object>>> listUsers(
            @RequestParam(required = false) String username, @RequestParam(required = false) String realName,
            @RequestParam(required = false) String mobile, @RequestParam(required = false) String email,
            @RequestParam(required = false) String status, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listUsers(ctx.resolve(auth, req), username, realName, mobile, email, status));
    }

    @PostMapping("/users")
    public TianquanApiResponse<Map<String, Object>> createUser(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createUser(ctx.resolve(auth, req), body));
    }

    @PutMapping("/users/{id}")
    public TianquanApiResponse<Map<String, Object>> updateUser(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateUser(ctx.resolve(auth, req), id, body));
    }

    @PatchMapping("/users/{id}/status")
    public TianquanApiResponse<Void> updateUserStatus(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        service.updateUserStatus(ctx.resolve(auth, req), id, String.valueOf(body.get("status")),
                body.get("reason") == null ? "" : String.valueOf(body.get("reason")));
        return TianquanApiResponse.ok("用户状态已更新", null);
    }

    // ---- Tenant Staffs ----
    @GetMapping("/staffs")
    public TianquanApiResponse<List<Map<String, Object>>> listStaffs(
            @RequestParam(required = false) Long orgId, @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String empNo, @RequestParam(required = false) String name,
            @RequestParam(required = false) String status, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listStaffs(ctx.resolve(auth, req), orgId, deptId, empNo, name, status));
    }

    @PostMapping("/staffs")
    public TianquanApiResponse<Map<String, Object>> createStaff(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createStaff(ctx.resolve(auth, req), body));
    }

    @PutMapping("/staffs/{id}")
    public TianquanApiResponse<Map<String, Object>> updateStaff(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateStaff(ctx.resolve(auth, req), id, body));
    }

    @PostMapping("/staffs/{id}/archive")
    public TianquanApiResponse<Void> archiveStaff(
            @PathVariable long id, @RequestBody(required = false) Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        String leaveDate = body != null && body.get("leaveDate") != null ? String.valueOf(body.get("leaveDate")) : null;
        String reason = body != null && body.get("reason") != null ? String.valueOf(body.get("reason")) : "";
        service.archiveStaff(ctx.resolve(auth, req), id, leaveDate, reason);
        return TianquanApiResponse.ok("职员已离职归档", null);
    }

    @PutMapping("/staffs/{id}/roles")
    @SuppressWarnings("unchecked")
    public TianquanApiResponse<Map<String, Object>> bindStaffRoles(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        List<Long> roleIds = body.get("roleIds") instanceof List<?> l
                ? l.stream().map(x -> ((Number) x).longValue()).toList()
                : List.of();
        String reason = body.get("reason") == null ? "" : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.bindStaffRoles(ctx.resolve(auth, req), id, roleIds, reason));
    }

    @GetMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> getEmpNoRule(Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.getEmpNoRule(ctx.resolve(auth, req)));
    }

    @PutMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> saveEmpNoRule(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.saveEmpNoRule(ctx.resolve(auth, req), body));
    }
}

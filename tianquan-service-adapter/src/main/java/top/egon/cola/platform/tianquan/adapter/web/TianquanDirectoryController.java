package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.DirectoryApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanDirectoryController {

    private final DirectoryApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanDirectoryController(DirectoryApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    // 1. Tenants (System super-admin only)
    @GetMapping("/tenants")
    public TianquanApiResponse<List<Map<String, Object>>> listTenants(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listTenants(actorResolver.requireActor(), name, code, status));
    }

    @GetMapping("/tenants/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageTenants(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageTenants(
                actorResolver.requireActor(), name, code, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @GetMapping("/tenants/gateway-meta")
    public TianquanApiResponse<Map<String, Object>> getTenantGatewayMeta() {
        return TianquanApiResponse.ok(service.getTenantGatewayMeta(actorResolver.requireActor()));
    }

    @PostMapping("/tenants")
    public TianquanApiResponse<Map<String, Object>> createTenant(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createTenant(actorResolver.requireActor(), body));
    }

    @PutMapping("/tenants/{id}")
    public TianquanApiResponse<Map<String, Object>> updateTenant(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateTenant(actorResolver.requireActor(), id, body));
    }

    @PutMapping("/tenants/{id}/apps")
    public TianquanApiResponse<Map<String, Object>> updateTenantApps(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateTenantApps(actorResolver.requireActor(), id, body));
    }

    @PutMapping("/tenants/{id}/admins")
    public TianquanApiResponse<Map<String, Object>> bindTenantAdmins(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.bindTenantAdmins(actorResolver.requireActor(), id, body));
    }

    @PostMapping("/tenants/{id}/bootstrap")
    public TianquanApiResponse<Map<String, Object>> triggerTenantBootstrap(@PathVariable long id) {
        return TianquanApiResponse.ok(service.triggerTenantBootstrap(actorResolver.requireActor(), id));
    }

    @GetMapping("/tenants/{id}/bootstrap-events")
    public TianquanApiResponse<List<Map<String, Object>>> listTenantBootstrapEvents(@PathVariable long id) {
        return TianquanApiResponse.ok(service.listTenantBootstrapEvents(actorResolver.requireActor(), id));
    }

    @PostMapping("/tenants/{id}/sync-routes")
    public TianquanApiResponse<Map<String, Object>> syncTenantRoutes(@PathVariable long id) {
        return TianquanApiResponse.ok(service.syncTenantRoutes(actorResolver.requireActor(), id));
    }

    @DeleteMapping("/tenants/{id}")
    public TianquanApiResponse<Void> deleteTenant(@PathVariable long id) {
        service.deleteTenant(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("租户已删除并清理 Cilium 路由", null);
    }

    // 2. Regions & Levels
    @GetMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> listRegionLevels() {
        return TianquanApiResponse.ok(service.listRegionLevels(actorResolver.requireActor()));
    }

    @PutMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> saveRegionLevels(@RequestBody List<Map<String, Object>> levels) {
        return TianquanApiResponse.ok(service.saveRegionLevels(actorResolver.requireActor(), levels));
    }

    @GetMapping("/regions")
    public TianquanApiResponse<List<Map<String, Object>>> listRegions(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Integer levelNo,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listRegions(actorResolver.requireActor(), name, code, levelNo, status));
    }

    @GetMapping("/regions/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageRegions(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Integer levelNo,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageRegions(
                actorResolver.requireActor(), name, code, levelNo, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/regions")
    public TianquanApiResponse<Map<String, Object>> createRegion(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRegion(actorResolver.requireActor(), body));
    }

    @PutMapping("/regions/{id}")
    public TianquanApiResponse<Map<String, Object>> updateRegion(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateRegion(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/regions/{id}")
    public TianquanApiResponse<Void> deleteRegion(@PathVariable long id) {
        service.deleteRegion(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 3. Organizations
    @GetMapping("/organizations")
    public TianquanApiResponse<List<Map<String, Object>>> listOrganizations(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Long regionId,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listOrganizations(actorResolver.requireActor(), name, code, regionId, status));
    }

    @GetMapping("/organizations/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageOrganizations(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Long regionId,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageOrganizations(
                actorResolver.requireActor(), name, code, regionId, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/organizations")
    public TianquanApiResponse<Map<String, Object>> createOrganization(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createOrganization(actorResolver.requireActor(), body));
    }

    @PutMapping("/organizations/{id}")
    public TianquanApiResponse<Map<String, Object>> updateOrganization(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateOrganization(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/organizations/{id}")
    public TianquanApiResponse<Void> deleteOrganization(@PathVariable long id) {
        service.deleteOrganization(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 4. Departments
    @GetMapping("/departments")
    public TianquanApiResponse<List<Map<String, Object>>> listDepartments(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listDepartments(actorResolver.requireActor(), orgId, name, code, status));
    }

    @GetMapping("/departments/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageDepartments(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageDepartments(
                actorResolver.requireActor(), orgId, name, code, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/departments")
    public TianquanApiResponse<Map<String, Object>> createDepartment(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createDepartment(actorResolver.requireActor(), body));
    }

    @PutMapping("/departments/{id}")
    public TianquanApiResponse<Map<String, Object>> updateDepartment(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateDepartment(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/departments/{id}")
    public TianquanApiResponse<Void> deleteDepartment(@PathVariable long id) {
        service.deleteDepartment(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 5. Positions
    @GetMapping("/positions")
    public TianquanApiResponse<List<Map<String, Object>>> listPositions(
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String sequence,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listPositions(actorResolver.requireActor(), deptId, name, code, sequence, status));
    }

    @GetMapping("/positions/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pagePositions(
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String sequence,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pagePositions(
                actorResolver.requireActor(), deptId, name, code, sequence, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/positions")
    public TianquanApiResponse<Map<String, Object>> createPosition(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createPosition(actorResolver.requireActor(), body));
    }

    @PutMapping("/positions/{id}")
    public TianquanApiResponse<Map<String, Object>> updatePosition(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updatePosition(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/positions/{id}")
    public TianquanApiResponse<Void> deletePosition(@PathVariable long id) {
        service.deletePosition(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 6. Users
    @GetMapping("/users")
    public TianquanApiResponse<List<Map<String, Object>>> listUsers(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String realName,
            @RequestParam(required = false) String mobile,
            @RequestParam(required = false) String email,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listUsers(actorResolver.requireActor(), username, realName, mobile, email, status));
    }

    @GetMapping("/users/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageUsers(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String realName,
            @RequestParam(required = false) String mobile,
            @RequestParam(required = false) String email,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageUsers(
                actorResolver.requireActor(), username, realName, mobile, email, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/users")
    public TianquanApiResponse<Map<String, Object>> createUser(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createUser(actorResolver.requireActor(), body));
    }

    @PutMapping("/users/{id}")
    public TianquanApiResponse<Map<String, Object>> updateUser(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateUser(actorResolver.requireActor(), id, body));
    }

    @PatchMapping("/users/{id}/status")
    public TianquanApiResponse<Void> updateUserStatus(@PathVariable long id, @RequestBody Map<String, Object> body) {
        service.updateUserStatus(
                actorResolver.requireActor(),
                id,
                String.valueOf(body.getOrDefault("status", "ACTIVE")),
                body.get("reason") == null ? null : String.valueOf(body.get("reason"))
        );
        return TianquanApiResponse.ok("状态已更新", null);
    }

    // 7. Staffs & EmpNo Rule
    @GetMapping("/staffs")
    public TianquanApiResponse<List<Map<String, Object>>> listStaffs(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String empNo,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listStaffs(actorResolver.requireActor(), orgId, deptId, empNo, name, status));
    }

    @GetMapping("/staffs/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageStaffs(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String empNo,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageStaffs(
                actorResolver.requireActor(), orgId, deptId, empNo, name, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/staffs")
    public TianquanApiResponse<Map<String, Object>> createStaff(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createStaff(actorResolver.requireActor(), body));
    }

    @PutMapping("/staffs/{id}")
    public TianquanApiResponse<Map<String, Object>> updateStaff(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateStaff(actorResolver.requireActor(), id, body));
    }

    @PostMapping("/staffs/{id}/archive")
    public TianquanApiResponse<Void> archiveStaff(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String leaveDate = body == null || body.get("leaveDate") == null ? null : String.valueOf(body.get("leaveDate"));
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        service.archiveStaff(actorResolver.requireActor(), id, leaveDate, reason);
        return TianquanApiResponse.ok("离职归档成功", null);
    }

    @PutMapping("/staffs/{id}/roles")
    public TianquanApiResponse<Map<String, Object>> bindStaffRoles(@PathVariable long id, @RequestBody Map<String, Object> body) {
        List<Long> roleIds = new ArrayList<>();
        if (body.get("roleIds") instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Number n) roleIds.add(n.longValue());
                else if (item != null && !String.valueOf(item).isBlank()) roleIds.add(Long.parseLong(String.valueOf(item)));
            }
        }
        String reason = body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.bindStaffRoles(actorResolver.requireActor(), id, roleIds, reason));
    }

    @GetMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> getEmpNoRule() {
        return TianquanApiResponse.ok(service.getEmpNoRule(actorResolver.requireActor()));
    }

    @PutMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> saveEmpNoRule(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.saveEmpNoRule(actorResolver.requireActor(), body));
    }
}

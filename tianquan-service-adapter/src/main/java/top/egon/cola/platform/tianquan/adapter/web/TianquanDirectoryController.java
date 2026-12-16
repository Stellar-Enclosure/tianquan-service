package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.DirectoryApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScope;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanDirectoryController {

    private final DirectoryApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanDirectoryController(DirectoryApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    // 1. Tenants (System super-admin only)
    @Operation(operationId = "tianquan.directory.listTenants", summary = "List tenants")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/tenants")
    public TianquanApiResponse<List<Map<String, Object>>> listTenants(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listTenants(actorResolver.requireActor(), name, code, status));
    }

    @Operation(operationId = "tianquan.directory.pageTenants", summary = "Page tenants")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.directory.getTenantGatewayMeta", summary = "Get tenant gateway routing metadata")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/tenants/gateway-meta")
    public TianquanApiResponse<Map<String, Object>> getTenantGatewayMeta() {
        return TianquanApiResponse.ok(service.getTenantGatewayMeta(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.directory.createTenant", summary = "Create tenant")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/tenants")
    public TianquanApiResponse<Map<String, Object>> createTenant(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createTenant(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateTenant", summary = "Update tenant")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/tenants/{id}")
    public TianquanApiResponse<Map<String, Object>> updateTenant(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateTenant(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.updateTenantApps", summary = "Update tenant subscribed applications")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/tenants/{id}/apps")
    public TianquanApiResponse<Map<String, Object>> updateTenantApps(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateTenantApps(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.bindTenantAdmins", summary = "Bind tenant administrators")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/tenants/{id}/admins")
    public TianquanApiResponse<Map<String, Object>> bindTenantAdmins(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.bindTenantAdmins(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.triggerTenantBootstrap", summary = "Trigger tenant data bootstrap")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/tenants/{id}/bootstrap")
    public TianquanApiResponse<Map<String, Object>> triggerTenantBootstrap(@PathVariable long id) {
        return TianquanApiResponse.ok(service.triggerTenantBootstrap(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.directory.listTenantBootstrapEvents", summary = "List tenant bootstrap events")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/tenants/{id}/bootstrap-events")
    public TianquanApiResponse<List<Map<String, Object>>> listTenantBootstrapEvents(@PathVariable long id) {
        return TianquanApiResponse.ok(service.listTenantBootstrapEvents(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.directory.syncTenantRoutes", summary = "Sync tenant Gateway API HTTPRoutes")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/tenants/{id}/sync-routes")
    public TianquanApiResponse<Map<String, Object>> syncTenantRoutes(@PathVariable long id) {
        return TianquanApiResponse.ok(service.syncTenantRoutes(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.directory.deleteTenant", summary = "Delete tenant and clean up routes")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/tenants/{id}")
    public TianquanApiResponse<Void> deleteTenant(@PathVariable long id) {
        service.deleteTenant(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("租户已删除并清理 Cilium 路由", null);
    }

    // 2. Regions & Levels
    @Operation(operationId = "tianquan.directory.listRegionLevels", summary = "List region hierarchy levels")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> listRegionLevels() {
        return TianquanApiResponse.ok(service.listRegionLevels(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.directory.saveRegionLevels", summary = "Save region hierarchy levels")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/region-levels")
    public TianquanApiResponse<List<Map<String, Object>>> saveRegionLevels(@RequestBody List<Map<String, Object>> levels) {
        return TianquanApiResponse.ok(service.saveRegionLevels(actorResolver.requireActor(), levels));
    }

    @Operation(operationId = "tianquan.directory.listRegions", summary = "List regions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/regions")
    public TianquanApiResponse<List<Map<String, Object>>> listRegions(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Integer levelNo,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listRegions(actorResolver.requireActor(), name, code, levelNo, status));
    }

    @Operation(operationId = "tianquan.directory.pageRegions", summary = "Page regions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.directory.createRegion", summary = "Create region")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/regions")
    public TianquanApiResponse<Map<String, Object>> createRegion(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRegion(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateRegion", summary = "Update region")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/regions/{id}")
    public TianquanApiResponse<Map<String, Object>> updateRegion(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateRegion(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.deleteRegion", summary = "Delete region")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/regions/{id}")
    public TianquanApiResponse<Void> deleteRegion(@PathVariable long id) {
        service.deleteRegion(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 3. Organizations
    @Operation(operationId = "tianquan.directory.listOrganizations", summary = "List organizations")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.orgs", fallbackMenus = {"tianquan.page.depts", "tianquan.page.positions", "tianquan.page.staffs", "tianquan.page.users", "tianquan.page.roles"})
    @GetMapping("/organizations")
    public TianquanApiResponse<List<Map<String, Object>>> listOrganizations(
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) Long regionId,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listOrganizations(actorResolver.requireActor(), name, code, regionId, status));
    }

    @Operation(operationId = "tianquan.directory.pageOrganizations", summary = "Page organizations")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.orgs")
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

    @Operation(operationId = "tianquan.directory.createOrganization", summary = "Create organization")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.orgs", action = "org:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/organizations")
    public TianquanApiResponse<Map<String, Object>> createOrganization(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createOrganization(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateOrganization", summary = "Update organization")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.orgs", action = "org:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/organizations/{id}")
    public TianquanApiResponse<Map<String, Object>> updateOrganization(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateOrganization(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.deleteOrganization", summary = "Delete organization")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.orgs", action = "org:delete", mode = TianquanDataScope.Mode.WRITE)
    @DeleteMapping("/organizations/{id}")
    public TianquanApiResponse<Void> deleteOrganization(@PathVariable long id) {
        service.deleteOrganization(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 4. Departments
    @Operation(operationId = "tianquan.directory.listDepartments", summary = "List departments")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.depts", fallbackMenus = {"tianquan.page.orgs", "tianquan.page.positions", "tianquan.page.staffs", "tianquan.page.users", "tianquan.page.roles"})
    @GetMapping("/departments")
    public TianquanApiResponse<List<Map<String, Object>>> listDepartments(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listDepartments(actorResolver.requireActor(), orgId, name, code, status));
    }

    @Operation(operationId = "tianquan.directory.pageDepartments", summary = "Page departments")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.depts")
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

    @Operation(operationId = "tianquan.directory.createDepartment", summary = "Create department")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.depts", action = "dept:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/departments")
    public TianquanApiResponse<Map<String, Object>> createDepartment(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createDepartment(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateDepartment", summary = "Update department")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.depts", action = "dept:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/departments/{id}")
    public TianquanApiResponse<Map<String, Object>> updateDepartment(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateDepartment(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.deleteDepartment", summary = "Delete department")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.depts", action = "dept:delete", mode = TianquanDataScope.Mode.WRITE)
    @DeleteMapping("/departments/{id}")
    public TianquanApiResponse<Void> deleteDepartment(@PathVariable long id) {
        service.deleteDepartment(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 5. Positions
    @Operation(operationId = "tianquan.directory.listPositions", summary = "List positions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.positions", fallbackMenus = {"tianquan.page.depts", "tianquan.page.staffs"})
    @GetMapping("/positions")
    public TianquanApiResponse<List<Map<String, Object>>> listPositions(
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String sequence,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listPositions(actorResolver.requireActor(), deptId, name, code, sequence, status));
    }

    @Operation(operationId = "tianquan.directory.pagePositions", summary = "Page positions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.positions")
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

    @Operation(operationId = "tianquan.directory.createPosition", summary = "Create position")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.positions", action = "position:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/positions")
    public TianquanApiResponse<Map<String, Object>> createPosition(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createPosition(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updatePosition", summary = "Update position")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.positions", action = "position:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/positions/{id}")
    public TianquanApiResponse<Map<String, Object>> updatePosition(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updatePosition(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.deletePosition", summary = "Delete position")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.positions", action = "position:delete", mode = TianquanDataScope.Mode.WRITE)
    @DeleteMapping("/positions/{id}")
    public TianquanApiResponse<Void> deletePosition(@PathVariable long id) {
        service.deletePosition(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 6. Users
    @Operation(operationId = "tianquan.directory.listUsers", summary = "List user accounts")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.users", fallbackMenus = {"tianquan.page.staffs"})
    @GetMapping("/users")
    public TianquanApiResponse<List<Map<String, Object>>> listUsers(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String realName,
            @RequestParam(required = false) String mobile,
            @RequestParam(required = false) String email,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listUsers(actorResolver.requireActor(), username, realName, mobile, email, status));
    }

    @Operation(operationId = "tianquan.directory.pageUsers", summary = "Page user accounts")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.users")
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

    @Operation(operationId = "tianquan.directory.createUser", summary = "Create user account")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.users", action = "user:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/users")
    public TianquanApiResponse<Map<String, Object>> createUser(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createUser(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateUser", summary = "Update user account")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.users", action = "user:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/users/{id}")
    public TianquanApiResponse<Map<String, Object>> updateUser(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateUser(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.updateUserStatus", summary = "Update user account status")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.users", action = "user:status", mode = TianquanDataScope.Mode.WRITE)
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
    @Operation(operationId = "tianquan.directory.listStaffs", summary = "List staff members")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", fallbackMenus = {"tianquan.page.depts", "tianquan.page.orgs"})
    @GetMapping("/staffs")
    public TianquanApiResponse<List<Map<String, Object>>> listStaffs(
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) Long deptId,
            @RequestParam(required = false) String empNo,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listStaffs(actorResolver.requireActor(), orgId, deptId, empNo, name, status));
    }

    @Operation(operationId = "tianquan.directory.pageStaffs", summary = "Page staff members")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs")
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

    @Operation(operationId = "tianquan.directory.createStaff", summary = "Create staff member")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", action = "staff:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/staffs")
    public TianquanApiResponse<Map<String, Object>> createStaff(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createStaff(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.directory.updateStaff", summary = "Update staff member")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", action = "staff:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/staffs/{id}")
    public TianquanApiResponse<Map<String, Object>> updateStaff(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateStaff(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.directory.archiveStaff", summary = "Archive departed staff member")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", action = "staff:archive", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/staffs/{id}/archive")
    public TianquanApiResponse<Void> archiveStaff(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String leaveDate = body == null || body.get("leaveDate") == null ? null : String.valueOf(body.get("leaveDate"));
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        service.archiveStaff(actorResolver.requireActor(), id, leaveDate, reason);
        return TianquanApiResponse.ok("离职归档成功", null);
    }

    @Operation(operationId = "tianquan.directory.bindStaffRoles", summary = "Bind RBAC3 roles to staff member")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", action = "staff:role:assign", mode = TianquanDataScope.Mode.WRITE)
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

    @Operation(operationId = "tianquan.directory.getEmpNoRule", summary = "Get employee number generation rule")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> getEmpNoRule() {
        return TianquanApiResponse.ok(service.getEmpNoRule(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.directory.saveEmpNoRule", summary = "Save employee number generation rule")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.staffs", action = "staff:empno:rule", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/staffs/emp-no-rule")
    public TianquanApiResponse<Map<String, Object>> saveEmpNoRule(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.saveEmpNoRule(actorResolver.requireActor(), body));
    }
}

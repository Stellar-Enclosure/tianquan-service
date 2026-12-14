package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.RbacApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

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
public class TianquanRbacController {

    private final RbacApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanRbacController(RbacApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @Operation(operationId = "tianquan.rbac.listRoleGroups", summary = "List RBAC3 role groups")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/role-groups")
    public TianquanApiResponse<List<Map<String, Object>>> listRoleGroups() {
        return TianquanApiResponse.ok(service.listRoleGroups(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.rbac.createRoleGroup", summary = "Create RBAC3 role group")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/role-groups")
    public TianquanApiResponse<Map<String, Object>> createRoleGroup(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRoleGroup(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.rbac.listRoles", summary = "List RBAC3 roles")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/roles")
    public TianquanApiResponse<List<Map<String, Object>>> listRoles(
            @RequestParam(required = false) Long groupId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String originType,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listRoles(actorResolver.requireActor(), groupId, name, code, originType, status));
    }

    @Operation(operationId = "tianquan.rbac.pageRoles", summary = "Page RBAC3 roles")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/roles/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageRoles(
            @RequestParam(required = false) Long groupId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String originType,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageRoles(
                actorResolver.requireActor(), groupId, name, code, originType, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @Operation(operationId = "tianquan.rbac.createRole", summary = "Create RBAC3 role")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/roles")
    public TianquanApiResponse<Map<String, Object>> createRole(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRole(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.rbac.updateRole", summary = "Update RBAC3 role")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/roles/{id}")
    public TianquanApiResponse<Map<String, Object>> updateRole(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateRole(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.rbac.deleteRole", summary = "Delete RBAC3 role")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/roles/{id}")
    public TianquanApiResponse<Void> deleteRole(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.deleteRole(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @Operation(operationId = "tianquan.rbac.getRoleGrants", summary = "Get RBAC3 role menu, action, field, and data-scope grants")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/roles/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> getRoleGrants(@PathVariable long id) {
        return TianquanApiResponse.ok(service.getRoleGrants(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.rbac.saveRoleGrants", summary = "Save RBAC3 role grants")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/roles/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> saveRoleGrants(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.saveRoleGrants(actorResolver.requireActor(), id, body));
    }

    @SuppressWarnings("unchecked")
    @Operation(operationId = "tianquan.rbac.resolveRegions", summary = "Resolve organization targets from region scope")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/datascope/resolve-regions")
    public TianquanApiResponse<List<Map<String, Object>>> resolveRegions(@RequestBody Map<String, Object> body) {
        List<Map<String, Object>> targets = body.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
        return TianquanApiResponse.ok(service.resolveOrgsByRegionTargets(actorResolver.requireActor(), targets));
    }

    // Resource Catalog (full CRUD + live sync from Tianshu)
    @Operation(operationId = "tianquan.rbac.syncFromTianshu", summary = "Sync RBAC3 resource catalog from Tianshu")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/catalog/sync-tianshu")
    public TianquanApiResponse<Map<String, Object>> syncFromTianshu() {
        return TianquanApiResponse.ok(service.syncCatalogFromTianshu(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.rbac.listCatalogApps", summary = "List RBAC3 resource catalog applications")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/catalog/apps")
    public TianquanApiResponse<List<Map<String, Object>>> listCatalogApps(
            @RequestParam(defaultValue = "false") boolean onlySubscribed) {
        return TianquanApiResponse.ok(service.listCatalogApps(actorResolver.requireActor(), onlySubscribed));
    }

    @Operation(operationId = "tianquan.rbac.createMenu", summary = "Create RBAC3 menu resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/catalog/menus")
    public TianquanApiResponse<Map<String, Object>> createMenu(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createMenu(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.rbac.updateMenu", summary = "Update RBAC3 menu resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/catalog/menus/{id}")
    public TianquanApiResponse<Map<String, Object>> updateMenu(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateMenu(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.rbac.deleteMenu", summary = "Delete RBAC3 menu resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/catalog/menus/{id}")
    public TianquanApiResponse<Void> deleteMenu(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.deleteMenu(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @Operation(operationId = "tianquan.rbac.createAction", summary = "Create RBAC3 action resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/catalog/menus/{menuId}/actions")
    public TianquanApiResponse<Map<String, Object>> createAction(@PathVariable long menuId, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createAction(actorResolver.requireActor(), menuId, body));
    }

    @Operation(operationId = "tianquan.rbac.updateAction", summary = "Update RBAC3 action resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/catalog/actions/{id}")
    public TianquanApiResponse<Map<String, Object>> updateAction(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateAction(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.rbac.deleteAction", summary = "Delete RBAC3 action resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/catalog/actions/{id}")
    public TianquanApiResponse<Void> deleteAction(@PathVariable long id) {
        service.deleteAction(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @Operation(operationId = "tianquan.rbac.createField", summary = "Create RBAC3 field resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/catalog/menus/{menuId}/fields")
    public TianquanApiResponse<Map<String, Object>> createField(@PathVariable long menuId, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createField(actorResolver.requireActor(), menuId, body));
    }

    @Operation(operationId = "tianquan.rbac.updateField", summary = "Update RBAC3 field resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/catalog/fields/{id}")
    public TianquanApiResponse<Map<String, Object>> updateField(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateField(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.rbac.deleteField", summary = "Delete RBAC3 field resource")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/catalog/fields/{id}")
    public TianquanApiResponse<Void> deleteField(@PathVariable long id) {
        service.deleteField(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }
}

package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.RbacApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanRbacController {

    private final RbacApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanRbacController(RbacApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @GetMapping("/role-groups")
    public TianquanApiResponse<List<Map<String, Object>>> listRoleGroups() {
        return TianquanApiResponse.ok(service.listRoleGroups(actorResolver.requireActor()));
    }

    @PostMapping("/role-groups")
    public TianquanApiResponse<Map<String, Object>> createRoleGroup(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRoleGroup(actorResolver.requireActor(), body));
    }

    @GetMapping("/roles")
    public TianquanApiResponse<List<Map<String, Object>>> listRoles(
            @RequestParam(required = false) Long groupId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String originType,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listRoles(actorResolver.requireActor(), groupId, name, code, originType, status));
    }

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

    @PostMapping("/roles")
    public TianquanApiResponse<Map<String, Object>> createRole(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createRole(actorResolver.requireActor(), body));
    }

    @PutMapping("/roles/{id}")
    public TianquanApiResponse<Map<String, Object>> updateRole(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateRole(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/roles/{id}")
    public TianquanApiResponse<Void> deleteRole(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.deleteRole(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @GetMapping("/roles/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> getRoleGrants(@PathVariable long id) {
        return TianquanApiResponse.ok(service.getRoleGrants(actorResolver.requireActor(), id));
    }

    @PutMapping("/roles/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> saveRoleGrants(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.saveRoleGrants(actorResolver.requireActor(), id, body));
    }

    @SuppressWarnings("unchecked")
    @PostMapping("/datascope/resolve-regions")
    public TianquanApiResponse<List<Map<String, Object>>> resolveRegions(@RequestBody Map<String, Object> body) {
        List<Map<String, Object>> targets = body.get("targets") instanceof List<?> l ? (List<Map<String, Object>>) l : List.of();
        return TianquanApiResponse.ok(service.resolveOrgsByRegionTargets(actorResolver.requireActor(), targets));
    }

    // Resource Catalog (full CRUD + live sync from Tianshu)
    @PostMapping("/catalog/sync-tianshu")
    public TianquanApiResponse<Map<String, Object>> syncFromTianshu() {
        return TianquanApiResponse.ok(service.syncCatalogFromTianshu(actorResolver.requireActor()));
    }

    @GetMapping("/catalog/apps")
    public TianquanApiResponse<List<Map<String, Object>>> listCatalogApps(
            @RequestParam(defaultValue = "false") boolean onlySubscribed) {
        return TianquanApiResponse.ok(service.listCatalogApps(actorResolver.requireActor(), onlySubscribed));
    }

    @PostMapping("/catalog/menus")
    public TianquanApiResponse<Map<String, Object>> createMenu(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createMenu(actorResolver.requireActor(), body));
    }

    @PutMapping("/catalog/menus/{id}")
    public TianquanApiResponse<Map<String, Object>> updateMenu(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateMenu(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/catalog/menus/{id}")
    public TianquanApiResponse<Void> deleteMenu(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.deleteMenu(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @PostMapping("/catalog/menus/{menuId}/actions")
    public TianquanApiResponse<Map<String, Object>> createAction(@PathVariable long menuId, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createAction(actorResolver.requireActor(), menuId, body));
    }

    @PutMapping("/catalog/actions/{id}")
    public TianquanApiResponse<Map<String, Object>> updateAction(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateAction(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/catalog/actions/{id}")
    public TianquanApiResponse<Void> deleteAction(@PathVariable long id) {
        service.deleteAction(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    @PostMapping("/catalog/menus/{menuId}/fields")
    public TianquanApiResponse<Map<String, Object>> createField(@PathVariable long menuId, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createField(actorResolver.requireActor(), menuId, body));
    }

    @PutMapping("/catalog/fields/{id}")
    public TianquanApiResponse<Map<String, Object>> updateField(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateField(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/catalog/fields/{id}")
    public TianquanApiResponse<Void> deleteField(@PathVariable long id) {
        service.deleteField(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }
}

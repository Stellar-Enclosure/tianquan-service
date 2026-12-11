package top.egon.cola.platform.tianquan.server.unified;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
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
public class TianquanRbacController {

    private final TianquanRequestContext ctx;
    private final TianquanRbacService service;

    public TianquanRbacController(TianquanRequestContext ctx, TianquanRbacService service) {
        this.ctx = ctx;
        this.service = service;
    }

    // ---- Role Groups ----

    @GetMapping("/role-groups")
    public TianquanApiResponse<List<Map<String, Object>>> listRoleGroups(Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listRoleGroups(ctx.resolve(auth, req)));
    }

    @PostMapping("/role-groups")
    public TianquanApiResponse<Map<String, Object>> createRoleGroup(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createRoleGroup(ctx.resolve(auth, req), body));
    }

    // ---- Roles ----

    @GetMapping("/roles")
    public TianquanApiResponse<List<Map<String, Object>>> listRoles(
            @RequestParam(required = false) Long groupId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String originType,
            @RequestParam(required = false) String status,
            Authentication auth, HttpServletRequest req
    ) {
        return TianquanApiResponse.ok(service.listRoles(ctx.resolve(auth, req), groupId, name, code, originType, status));
    }

    @PostMapping("/roles")
    public TianquanApiResponse<Map<String, Object>> createRole(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createRole(ctx.resolve(auth, req), body));
    }

    @PutMapping("/roles/{roleId}")
    public TianquanApiResponse<Map<String, Object>> updateRole(
            @PathVariable long roleId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateRole(ctx.resolve(auth, req), roleId, body));
    }

    @DeleteMapping("/roles/{roleId}")
    public TianquanApiResponse<Void> deleteRole(
            @PathVariable long roleId, @RequestParam(required = false) String reason, Authentication auth, HttpServletRequest req) {
        service.deleteRole(ctx.resolve(auth, req), roleId, reason);
        return TianquanApiResponse.ok("角色已删除", null);
    }

    // ---- Role Grants & DataScope ----

    @GetMapping("/roles/{roleId}/grants")
    public TianquanApiResponse<Map<String, Object>> getRoleGrants(
            @PathVariable long roleId, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.getRoleGrants(ctx.resolve(auth, req), roleId));
    }

    @PutMapping("/roles/{roleId}/grants")
    public TianquanApiResponse<Map<String, Object>> saveRoleGrants(
            @PathVariable long roleId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.saveRoleGrants(ctx.resolve(auth, req), roleId, body));
    }

    @PostMapping("/datascope/resolve-regions")
    @SuppressWarnings("unchecked")
    public TianquanApiResponse<List<Map<String, Object>>> resolveRegions(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        var actor = ctx.resolve(auth, req);
        List<Map<String, Object>> targets = body.get("targets") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        return TianquanApiResponse.ok(service.resolveOrgsByRegionTargets(actor.tenantId(), targets));
    }

    // ---- Resource Catalog (Full CRUD) ----

    @GetMapping("/catalog/apps")
    public TianquanApiResponse<List<Map<String, Object>>> listCatalogApps(
            @RequestParam(defaultValue = "false") boolean onlySubscribed,
            Authentication auth, HttpServletRequest req
    ) {
        return TianquanApiResponse.ok(service.listCatalogApps(ctx.resolve(auth, req), onlySubscribed));
    }

    @PostMapping("/catalog/menus")
    public TianquanApiResponse<Map<String, Object>> createMenu(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createMenu(ctx.resolve(auth, req), body));
    }

    @PutMapping("/catalog/menus/{menuId}")
    public TianquanApiResponse<Map<String, Object>> updateMenu(
            @PathVariable long menuId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateMenu(ctx.resolve(auth, req), menuId, body));
    }

    @DeleteMapping("/catalog/menus/{menuId}")
    public TianquanApiResponse<Void> deleteMenu(
            @PathVariable long menuId, @RequestParam(required = false) String reason, Authentication auth, HttpServletRequest req) {
        service.deleteMenu(ctx.resolve(auth, req), menuId, reason);
        return TianquanApiResponse.ok("页面已删除", null);
    }

    @PostMapping("/catalog/menus/{menuId}/actions")
    public TianquanApiResponse<Map<String, Object>> createAction(
            @PathVariable long menuId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createAction(ctx.resolve(auth, req), menuId, body));
    }

    @PutMapping("/catalog/actions/{actionId}")
    public TianquanApiResponse<Map<String, Object>> updateAction(
            @PathVariable long actionId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateAction(ctx.resolve(auth, req), actionId, body));
    }

    @DeleteMapping("/catalog/actions/{actionId}")
    public TianquanApiResponse<Void> deleteAction(
            @PathVariable long actionId, Authentication auth, HttpServletRequest req) {
        service.deleteAction(ctx.resolve(auth, req), actionId);
        return TianquanApiResponse.ok("按钮已删除", null);
    }

    @PostMapping("/catalog/menus/{menuId}/fields")
    public TianquanApiResponse<Map<String, Object>> createField(
            @PathVariable long menuId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createField(ctx.resolve(auth, req), menuId, body));
    }

    @PutMapping("/catalog/fields/{fieldId}")
    public TianquanApiResponse<Map<String, Object>> updateField(
            @PathVariable long fieldId, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateField(ctx.resolve(auth, req), fieldId, body));
    }

    @DeleteMapping("/catalog/fields/{fieldId}")
    public TianquanApiResponse<Void> deleteField(
            @PathVariable long fieldId, Authentication auth, HttpServletRequest req) {
        service.deleteField(ctx.resolve(auth, req), fieldId);
        return TianquanApiResponse.ok("字段已删除", null);
    }
}

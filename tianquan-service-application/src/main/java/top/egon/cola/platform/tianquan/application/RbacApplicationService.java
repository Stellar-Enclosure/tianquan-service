package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.RbacGateway;
import top.egon.cola.platform.tianquan.domain.gateway.TianshuCatalogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

@Service
public class RbacApplicationService {

    private final RbacGateway rbacGateway;
    private final TianshuCatalogGateway tianshuCatalogGateway;

    public RbacApplicationService(RbacGateway rbacGateway, TianshuCatalogGateway tianshuCatalogGateway) {
        this.rbacGateway = rbacGateway;
        this.tianshuCatalogGateway = tianshuCatalogGateway;
    }

    @Transactional
    public Map<String, Object> syncCatalogFromTianshu(ActorContext actor) {
        return tianshuCatalogGateway.syncFromTianshu(actor);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listRoleGroups(ActorContext actor) {
        return rbacGateway.listRoleGroups(actor);
    }

    @Transactional
    public Map<String, Object> createRoleGroup(ActorContext actor, Map<String, Object> body) {
        return rbacGateway.createRoleGroup(actor, body);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listRoles(ActorContext actor, Long groupId, String name, String code,
                                               String originType, String status) {
        return rbacGateway.listRoles(actor, groupId, name, code, originType, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageRoles(
            ActorContext actor, Long groupId, String name, String code,
            String originType, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(rbacGateway.listRoles(actor, groupId, name, code, originType, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createRole(ActorContext actor, Map<String, Object> body) {
        return rbacGateway.createRole(actor, body);
    }

    @Transactional
    public Map<String, Object> updateRole(ActorContext actor, long roleId, Map<String, Object> body) {
        return rbacGateway.updateRole(actor, roleId, body);
    }

    @Transactional
    public void deleteRole(ActorContext actor, long roleId, String reason) {
        rbacGateway.deleteRole(actor, roleId, reason);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getRoleGrants(ActorContext actor, long roleId) {
        return rbacGateway.getRoleGrants(actor, roleId);
    }

    @Transactional
    public Map<String, Object> saveRoleGrants(ActorContext actor, long roleId, Map<String, Object> body) {
        return rbacGateway.saveRoleGrants(actor, roleId, body);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> resolveOrgsByRegionTargets(ActorContext actor, List<Map<String, Object>> targets) {
        return rbacGateway.resolveOrgsByRegionTargets(actor.tenantId(), targets);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listCatalogApps(ActorContext actor, boolean onlySubscribed) {
        return rbacGateway.listCatalogApps(actor, onlySubscribed);
    }

    @Transactional
    public Map<String, Object> createMenu(ActorContext actor, Map<String, Object> body) {
        return rbacGateway.createMenu(actor, body);
    }

    @Transactional
    public Map<String, Object> updateMenu(ActorContext actor, long menuId, Map<String, Object> body) {
        return rbacGateway.updateMenu(actor, menuId, body);
    }

    @Transactional
    public void deleteMenu(ActorContext actor, long menuId, String reason) {
        rbacGateway.deleteMenu(actor, menuId, reason);
    }

    @Transactional
    public Map<String, Object> createAction(ActorContext actor, long menuId, Map<String, Object> body) {
        return rbacGateway.createAction(actor, menuId, body);
    }

    @Transactional
    public Map<String, Object> updateAction(ActorContext actor, long actionId, Map<String, Object> body) {
        return rbacGateway.updateAction(actor, actionId, body);
    }

    @Transactional
    public void deleteAction(ActorContext actor, long actionId) {
        rbacGateway.deleteAction(actor, actionId);
    }

    @Transactional
    public Map<String, Object> createField(ActorContext actor, long menuId, Map<String, Object> body) {
        return rbacGateway.createField(actor, menuId, body);
    }

    @Transactional
    public Map<String, Object> updateField(ActorContext actor, long fieldId, Map<String, Object> body) {
        return rbacGateway.updateField(actor, fieldId, body);
    }

    @Transactional
    public void deleteField(ActorContext actor, long fieldId) {
        rbacGateway.deleteField(actor, fieldId);
    }
}

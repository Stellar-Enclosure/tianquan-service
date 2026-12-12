package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;
import java.util.Set;

public interface RbacGateway {
    Set<String> subscribedApps(long tenantId);
    Set<String> configuredSubscribedApps(long tenantId);

    List<Map<String, Object>> listRoleGroups(ActorContext actor);
    Map<String, Object> createRoleGroup(ActorContext actor, Map<String, Object> body);

    List<Map<String, Object>> listRoles(ActorContext actor, Long groupId, String name, String code, String originType, String status);
    Map<String, Object> createRole(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateRole(ActorContext actor, long roleId, Map<String, Object> body);
    void deleteRole(ActorContext actor, long roleId, String reason);

    Map<String, Object> getRoleGrants(ActorContext actor, long roleId);
    Map<String, Object> saveRoleGrants(ActorContext actor, long roleId, Map<String, Object> body);

    List<Map<String, Object>> resolveOrgsByRegionTargets(long tenantId, List<Map<String, Object>> targets);
    List<String> cascadePruneTenant(long tenantId);
    List<String> cascadePruneAllTenants();

    List<Map<String, Object>> listCatalogApps(ActorContext actor, boolean onlySubscribed);
    Map<String, Object> createMenu(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateMenu(ActorContext actor, long menuId, Map<String, Object> body);
    void deleteMenu(ActorContext actor, long menuId, String reason);
    Map<String, Object> createAction(ActorContext actor, long menuId, Map<String, Object> body);
    Map<String, Object> updateAction(ActorContext actor, long actionId, Map<String, Object> body);
    void deleteAction(ActorContext actor, long actionId);
    Map<String, Object> createField(ActorContext actor, long menuId, Map<String, Object> body);
    Map<String, Object> updateField(ActorContext actor, long fieldId, Map<String, Object> body);
    void deleteField(ActorContext actor, long fieldId);
}

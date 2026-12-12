package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

public interface DirectoryGateway {
    List<Map<String, Object>> listTenants(ActorContext actor, String name, String code, String status);
    Map<String, Object> getTenantGatewayMeta(ActorContext actor);
    Map<String, Object> createTenant(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateTenant(ActorContext actor, long id, Map<String, Object> body);
    Map<String, Object> updateTenantApps(ActorContext actor, long id, Map<String, Object> body);
    Map<String, Object> bindTenantAdmins(ActorContext actor, long id, Map<String, Object> body);
    Map<String, Object> triggerTenantBootstrap(ActorContext actor, long id);
    List<Map<String, Object>> listTenantBootstrapEvents(ActorContext actor, long id);
    Map<String, Object> syncTenantRoutes(ActorContext actor, long id);
    void deleteTenant(ActorContext actor, long id);

    List<Map<String, Object>> listRegionLevels(ActorContext actor);
    List<Map<String, Object>> saveRegionLevels(ActorContext actor, List<Map<String, Object>> levels);
    List<Map<String, Object>> listRegions(ActorContext actor, String name, String code, Integer levelNo, String status);
    Map<String, Object> createRegion(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateRegion(ActorContext actor, long id, Map<String, Object> body);
    void deleteRegion(ActorContext actor, long id);

    List<Map<String, Object>> listOrganizations(ActorContext actor, String name, String code, Long regionId, String status);
    Map<String, Object> createOrganization(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateOrganization(ActorContext actor, long id, Map<String, Object> body);
    void deleteOrganization(ActorContext actor, long id);

    List<Map<String, Object>> listDepartments(ActorContext actor, Long orgId, String name, String code, String status);
    Map<String, Object> createDepartment(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateDepartment(ActorContext actor, long id, Map<String, Object> body);
    void deleteDepartment(ActorContext actor, long id);

    List<Map<String, Object>> listPositions(ActorContext actor, Long deptId, String name, String code, String sequence, String status);
    Map<String, Object> createPosition(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updatePosition(ActorContext actor, long id, Map<String, Object> body);
    void deletePosition(ActorContext actor, long id);

    List<Map<String, Object>> listUsers(ActorContext actor, String username, String realName, String mobile, String email, String status);
    Map<String, Object> createUser(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateUser(ActorContext actor, long id, Map<String, Object> body);
    void updateUserStatus(ActorContext actor, long id, String status, String reason);

    List<Map<String, Object>> listStaffs(ActorContext actor, Long orgId, Long deptId, String empNo, String name, String status);
    Map<String, Object> createStaff(ActorContext actor, Map<String, Object> body);
    Map<String, Object> updateStaff(ActorContext actor, long id, Map<String, Object> body);
    void archiveStaff(ActorContext actor, long id, String leaveDate, String reason);
    Map<String, Object> bindStaffRoles(ActorContext actor, long staffId, List<Long> roleIds, String reason);
    Map<String, Object> getEmpNoRule(ActorContext actor);
    Map<String, Object> saveEmpNoRule(ActorContext actor, Map<String, Object> body);
}

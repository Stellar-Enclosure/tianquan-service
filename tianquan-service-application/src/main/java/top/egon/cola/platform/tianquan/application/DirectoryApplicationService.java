package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.DirectoryGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

@Service
public class DirectoryApplicationService {

    private final DirectoryGateway directoryGateway;

    public DirectoryApplicationService(DirectoryGateway directoryGateway) {
        this.directoryGateway = directoryGateway;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listTenants(ActorContext actor, String name, String code, String status) {
        return directoryGateway.listTenants(actor, name, code, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageTenants(
            ActorContext actor, String name, String code, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listTenants(actor, name, code, status), pageQuery);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getTenantGatewayMeta(ActorContext actor) {
        return directoryGateway.getTenantGatewayMeta(actor);
    }

    @Transactional
    public Map<String, Object> createTenant(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createTenant(actor, body);
    }

    @Transactional
    public Map<String, Object> updateTenant(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateTenant(actor, id, body);
    }

    @Transactional
    public Map<String, Object> updateTenantApps(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateTenantApps(actor, id, body);
    }

    @Transactional
    public Map<String, Object> bindTenantAdmins(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.bindTenantAdmins(actor, id, body);
    }

    @Transactional
    public Map<String, Object> triggerTenantBootstrap(ActorContext actor, long id) {
        return directoryGateway.triggerTenantBootstrap(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listTenantBootstrapEvents(ActorContext actor, long id) {
        return directoryGateway.listTenantBootstrapEvents(actor, id);
    }

    @Transactional
    public Map<String, Object> syncTenantRoutes(ActorContext actor, long id) {
        return directoryGateway.syncTenantRoutes(actor, id);
    }

    @Transactional
    public void deleteTenant(ActorContext actor, long id) {
        directoryGateway.deleteTenant(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listRegionLevels(ActorContext actor) {
        return directoryGateway.listRegionLevels(actor);
    }

    @Transactional
    public List<Map<String, Object>> saveRegionLevels(ActorContext actor, List<Map<String, Object>> levels) {
        return directoryGateway.saveRegionLevels(actor, levels);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listRegions(ActorContext actor, String name, String code, Integer levelNo, String status) {
        return directoryGateway.listRegions(actor, name, code, levelNo, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageRegions(
            ActorContext actor, String name, String code, Integer levelNo, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listRegions(actor, name, code, levelNo, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createRegion(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createRegion(actor, body);
    }

    @Transactional
    public Map<String, Object> updateRegion(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateRegion(actor, id, body);
    }

    @Transactional
    public void deleteRegion(ActorContext actor, long id) {
        directoryGateway.deleteRegion(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listOrganizations(ActorContext actor, String name, String code, Long regionId, String status) {
        return directoryGateway.listOrganizations(actor, name, code, regionId, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageOrganizations(
            ActorContext actor, String name, String code, Long regionId, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listOrganizations(actor, name, code, regionId, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createOrganization(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createOrganization(actor, body);
    }

    @Transactional
    public Map<String, Object> updateOrganization(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateOrganization(actor, id, body);
    }

    @Transactional
    public void deleteOrganization(ActorContext actor, long id) {
        directoryGateway.deleteOrganization(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listDepartments(ActorContext actor, Long orgId, String name, String code, String status) {
        return directoryGateway.listDepartments(actor, orgId, name, code, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageDepartments(
            ActorContext actor, Long orgId, String name, String code, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listDepartments(actor, orgId, name, code, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createDepartment(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createDepartment(actor, body);
    }

    @Transactional
    public Map<String, Object> updateDepartment(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateDepartment(actor, id, body);
    }

    @Transactional
    public void deleteDepartment(ActorContext actor, long id) {
        directoryGateway.deleteDepartment(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listPositions(ActorContext actor, Long deptId, String name, String code, String sequence, String status) {
        return directoryGateway.listPositions(actor, deptId, name, code, sequence, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pagePositions(
            ActorContext actor, Long deptId, String name, String code, String sequence, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listPositions(actor, deptId, name, code, sequence, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createPosition(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createPosition(actor, body);
    }

    @Transactional
    public Map<String, Object> updatePosition(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updatePosition(actor, id, body);
    }

    @Transactional
    public void deletePosition(ActorContext actor, long id) {
        directoryGateway.deletePosition(actor, id);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listUsers(ActorContext actor, String username, String realName, String mobile, String email, String status) {
        return directoryGateway.listUsers(actor, username, realName, mobile, email, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageUsers(
            ActorContext actor, String username, String realName, String mobile, String email, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listUsers(actor, username, realName, mobile, email, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createUser(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createUser(actor, body);
    }

    @Transactional
    public Map<String, Object> updateUser(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateUser(actor, id, body);
    }

    @Transactional
    public void updateUserStatus(ActorContext actor, long id, String status, String reason) {
        directoryGateway.updateUserStatus(actor, id, status, reason);
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> listStaffs(ActorContext actor, Long orgId, Long deptId, String empNo, String name, String status) {
        return directoryGateway.listStaffs(actor, orgId, deptId, empNo, name, status);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageStaffs(
            ActorContext actor, Long orgId, Long deptId, String empNo, String name, String status, TianquanPageQuery pageQuery) {
        return TianquanPageData.slice(directoryGateway.listStaffs(actor, orgId, deptId, empNo, name, status), pageQuery);
    }

    @Transactional
    public Map<String, Object> createStaff(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.createStaff(actor, body);
    }

    @Transactional
    public Map<String, Object> updateStaff(ActorContext actor, long id, Map<String, Object> body) {
        return directoryGateway.updateStaff(actor, id, body);
    }

    @Transactional
    public void archiveStaff(ActorContext actor, long id, String leaveDate, String reason) {
        directoryGateway.archiveStaff(actor, id, leaveDate, reason);
    }

    @Transactional
    public Map<String, Object> bindStaffRoles(ActorContext actor, long staffId, List<Long> roleIds, String reason) {
        return directoryGateway.bindStaffRoles(actor, staffId, roleIds, reason);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getEmpNoRule(ActorContext actor) {
        return directoryGateway.getEmpNoRule(actor);
    }

    @Transactional
    public Map<String, Object> saveEmpNoRule(ActorContext actor, Map<String, Object> body) {
        return directoryGateway.saveEmpNoRule(actor, body);
    }
}

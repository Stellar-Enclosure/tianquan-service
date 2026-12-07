package top.egon.cola.platform.tianquan.shoubing.admin.oauth.dao;

import java.time.Instant;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.po.TenantIngressIdentityBindingPO;

@Mapper
public interface TenantIngressIdentityProvisionDAO {
    TenantIngressIdentityBindingPO selectBinding(@Param("tenantId") long tenantId,
            @Param("environment") String environment, @Param("code") String code);

    TenantIngressIdentityBindingPO lockBinding(@Param("tenantId") long tenantId,
            @Param("environment") String environment, @Param("code") String code);

    TenantIngressIdentityBindingPO selectByAuthHost(@Param("tenantId") long tenantId, @Param("authHost") String authHost);

    TenantIngressIdentityBindingPO selectByIdentityTenant(@Param("tenantId") long tenantId,
            @Param("identityTenantId") long identityTenantId);

    int claim(@Param("binding") TenantIngressIdentityBindingPO binding);

    int updateOwner(@Param("tenantId") long tenantId, @Param("id") long id, @Param("expectedVersion") long expectedVersion,
            @Param("identityTenantId") long identityTenantId, @Param("desiredRevision") long desiredRevision,
            @Param("appFacts") String appFacts, @Param("actor") String actor, @Param("updatedAt") Instant updatedAt);
}

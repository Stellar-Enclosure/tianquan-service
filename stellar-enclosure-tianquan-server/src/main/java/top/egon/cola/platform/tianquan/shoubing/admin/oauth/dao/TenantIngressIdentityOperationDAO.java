package top.egon.cola.platform.tianquan.shoubing.admin.oauth.dao;

import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.po.TenantIngressIdentityOperationPO;

@Mapper
public interface TenantIngressIdentityOperationDAO {
    TenantIngressIdentityOperationPO selectOperation(@Param("tenantId") long tenantId, @Param("environment") String environment,
            @Param("code") String code, @Param("changeId") String changeId, @Param("step") String step);

    int appendReceipt(@Param("operation") TenantIngressIdentityOperationPO operation);
}

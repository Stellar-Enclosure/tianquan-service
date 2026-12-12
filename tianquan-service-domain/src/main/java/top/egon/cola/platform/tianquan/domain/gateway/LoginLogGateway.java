package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

public interface LoginLogGateway {

    void record(
            long tenantId,
            Long userId,
            Long staffId,
            Long orgId,
            String username,
            String channel,
            String platform,
            String clientId,
            String clientName,
            String ipAddress,
            String result,
            String message
    );

    TianquanPageData<Map<String, Object>> queryMyPage(
            ActorContext actor,
            String result,
            String keyword,
            TianquanPageQuery pageQuery
    );

    TianquanPageData<Map<String, Object>> queryAdminPage(
            ActorContext actor,
            String username,
            String channel,
            String result,
            String ipAddress,
            String keyword,
            TianquanPageQuery pageQuery
    );
}

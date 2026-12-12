package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

public interface OperationLogGateway {
    void record(ActorContext actor, String biz, String appCode, String action, String result, Map<String, Object> summary);

    List<Map<String, Object>> query(
            ActorContext actor, String biz, Long tenantId, String appCode,
            Long staffId, Long orgId, String action, String result, String summaryQuery);

    TianquanPageData<Map<String, Object>> queryPage(
            ActorContext actor, String biz, Long tenantId, String appCode,
            Long staffId, Long orgId, String action, String result, String summaryQuery,
            TianquanPageQuery pageQuery);
}

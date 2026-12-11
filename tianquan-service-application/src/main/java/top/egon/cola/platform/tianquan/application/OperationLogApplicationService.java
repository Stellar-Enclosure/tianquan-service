package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

@Service
public class OperationLogApplicationService {

    private final OperationLogGateway operationLogGateway;

    public OperationLogApplicationService(OperationLogGateway operationLogGateway) {
        this.operationLogGateway = operationLogGateway;
    }

    @Transactional(readOnly = true)
    public List<Map<String, Object>> query(ActorContext actor, String biz, Long tenantId, String appCode,
                                           Long staffId, Long orgId, String action, String result, String summaryQuery) {
        return operationLogGateway.query(actor, biz, tenantId, appCode, staffId, orgId, action, result, summaryQuery);
    }
}

package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.platform.tianquan.application.OperationLogApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanOperationLogController {

    private final OperationLogApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanOperationLogController(OperationLogApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @GetMapping("/operation-logs")
    public TianquanApiResponse<List<Map<String, Object>>> queryLogs(
            @RequestParam(required = false) String biz,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String appCode,
            @RequestParam(required = false) Long staffId,
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String summaryQuery) {
        return TianquanApiResponse.ok(service.query(
                actorResolver.requireActor(), biz, tenantId, appCode, staffId, orgId, action, result, summaryQuery));
    }

    @GetMapping("/operation-logs/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageLogs(
            @RequestParam(required = false) String biz,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String appCode,
            @RequestParam(required = false) Long staffId,
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String summaryQuery,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.queryPage(
                actorResolver.requireActor(),
                biz, tenantId, appCode, staffId, orgId, action, result, summaryQuery,
                TianquanPageQuery.of(pageNo, pageSize)));
    }
}

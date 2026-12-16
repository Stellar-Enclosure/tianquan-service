package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.OperationLogApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScope;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanOperationLogController {

    private final OperationLogApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanOperationLogController(OperationLogApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @Operation(operationId = "tianquan.operationLog.queryLogs", summary = "List operation logs")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.oplogs")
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

    @Operation(operationId = "tianquan.operationLog.pageLogs", summary = "Page operation logs")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.oplogs")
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

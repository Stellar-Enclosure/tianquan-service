package top.egon.cola.platform.tianquan.server.unified;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan/operation-logs")
public class TianquanOperationLogController {

    private final TianquanRequestContext ctx;
    private final TianquanOperationLogService service;

    public TianquanOperationLogController(TianquanRequestContext ctx, TianquanOperationLogService service) {
        this.ctx = ctx;
        this.service = service;
    }

    @GetMapping
    public TianquanApiResponse<List<Map<String, Object>>> list(
            @RequestParam(required = false) String biz,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String appCode,
            @RequestParam(required = false) Long staffId,
            @RequestParam(required = false) Long orgId,
            @RequestParam(required = false) String action,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String summaryQuery,
            Authentication auth,
            HttpServletRequest req
    ) {
        var actor = ctx.resolve(auth, req);
        return TianquanApiResponse.ok(service.query(actor, biz, tenantId, appCode, staffId, orgId, action, result, summaryQuery));
    }
}

package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.LoginLogApplicationService;
import top.egon.cola.platform.tianquan.application.SelfProfileApplicationService;
import top.egon.cola.platform.tianquan.application.WorkspacePreferenceApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan/me")
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
public class TianquanWorkspaceController {

    private final WorkspacePreferenceApplicationService service;
    private final SelfProfileApplicationService profileService;
    private final LoginLogApplicationService loginLogService;
    private final ActorContextResolver actorResolver;

    public TianquanWorkspaceController(
            WorkspacePreferenceApplicationService service,
            SelfProfileApplicationService profileService,
            LoginLogApplicationService loginLogService,
            ActorContextResolver actorResolver
    ) {
        this.service = service;
        this.profileService = profileService;
        this.loginLogService = loginLogService;
        this.actorResolver = actorResolver;
    }

    @Operation(operationId = "tianquan.workspace.loadWorkspace", summary = "Load current user workspace preferences")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/workspace")
    public TianquanApiResponse<Map<String, Object>> loadWorkspace() {
        return TianquanApiResponse.ok(service.loadWorkspace(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.workspace.loadMyProfile", summary = "Load current user profile")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/profile")
    public TianquanApiResponse<Map<String, Object>> loadMyProfile() {
        return TianquanApiResponse.ok(profileService.loadMyProfile(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.workspace.updateMyProfile", summary = "Update current user profile")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/profile")
    public TianquanApiResponse<Map<String, Object>> updateMyProfile(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(profileService.updateMyProfile(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.workspace.pageMyLoginLogs", summary = "Page current user login logs")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/login-logs/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageMyLoginLogs(
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize
    ) {
        return TianquanApiResponse.ok(loginLogService.queryMyPage(
                actorResolver.requireActor(), result, keyword, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @Operation(operationId = "tianquan.workspace.addFavorite", summary = "Add favorite workspace page")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/favorites")
    public TianquanApiResponse<List<Map<String, Object>>> addFavorite(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.addFavorite(actorResolver.requireActor(), body == null ? Map.of() : body));
    }

    @Operation(operationId = "tianquan.workspace.removeFavorite", summary = "Remove favorite workspace page")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/favorites")
    public TianquanApiResponse<List<Map<String, Object>>> removeFavorite(@RequestParam String pageUrl) {
        return TianquanApiResponse.ok(service.removeFavorite(actorResolver.requireActor(), pageUrl));
    }

    @Operation(operationId = "tianquan.workspace.recordRecent", summary = "Record recent workspace page visit")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/recents")
    public TianquanApiResponse<List<Map<String, Object>>> recordRecent(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.recordRecent(actorResolver.requireActor(), body == null ? Map.of() : body));
    }
}

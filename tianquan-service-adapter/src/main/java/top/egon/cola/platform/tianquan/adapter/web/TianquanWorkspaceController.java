package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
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

    @GetMapping("/workspace")
    public TianquanApiResponse<Map<String, Object>> loadWorkspace() {
        return TianquanApiResponse.ok(service.loadWorkspace(actorResolver.requireActor()));
    }

    @GetMapping("/profile")
    public TianquanApiResponse<Map<String, Object>> loadMyProfile() {
        return TianquanApiResponse.ok(profileService.loadMyProfile(actorResolver.requireActor()));
    }

    @PutMapping("/profile")
    public TianquanApiResponse<Map<String, Object>> updateMyProfile(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(profileService.updateMyProfile(actorResolver.requireActor(), body));
    }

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

    @PostMapping("/favorites")
    public TianquanApiResponse<List<Map<String, Object>>> addFavorite(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.addFavorite(actorResolver.requireActor(), body == null ? Map.of() : body));
    }

    @DeleteMapping("/favorites")
    public TianquanApiResponse<List<Map<String, Object>>> removeFavorite(@RequestParam String pageUrl) {
        return TianquanApiResponse.ok(service.removeFavorite(actorResolver.requireActor(), pageUrl));
    }

    @PostMapping("/recents")
    public TianquanApiResponse<List<Map<String, Object>>> recordRecent(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.recordRecent(actorResolver.requireActor(), body == null ? Map.of() : body));
    }
}

package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.WorkspacePreferenceApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan/me")
public class TianquanWorkspaceController {

    private final WorkspacePreferenceApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanWorkspaceController(WorkspacePreferenceApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @GetMapping("/workspace")
    public TianquanApiResponse<Map<String, Object>> loadWorkspace() {
        return TianquanApiResponse.ok(service.loadWorkspace(actorResolver.requireActor()));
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

package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.AnnouncementApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScope;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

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
public class TianquanAnnouncementController {

    private final AnnouncementApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanAnnouncementController(AnnouncementApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

    @Operation(operationId = "tianquan.announcement.pageAnnouncements", summary = "Page announcements")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements")
    @GetMapping("/announcements/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageAnnouncements(
            @RequestParam(required = false) String title,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageAnnouncements(
                actorResolver.requireActor(), title, category, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @Operation(operationId = "tianquan.announcement.createAnnouncement", summary = "Create announcement")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements", action = "announcement:create", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/announcements")
    public TianquanApiResponse<Map<String, Object>> createAnnouncement(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createAnnouncement(actorResolver.requireActor(), body == null ? Map.of() : body));
    }

    @Operation(operationId = "tianquan.announcement.updateAnnouncement", summary = "Update announcement")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements", action = "announcement:edit", mode = TianquanDataScope.Mode.WRITE)
    @PutMapping("/announcements/{id}")
    public TianquanApiResponse<Map<String, Object>> updateAnnouncement(
            @PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateAnnouncement(actorResolver.requireActor(), id, body == null ? Map.of() : body));
    }

    @Operation(operationId = "tianquan.announcement.publishAnnouncement", summary = "Publish announcement")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements", action = "announcement:publish", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/announcements/{id}/publish")
    public TianquanApiResponse<Map<String, Object>> publishAnnouncement(@PathVariable long id) {
        return TianquanApiResponse.ok(service.publishAnnouncement(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.announcement.archiveAnnouncement", summary = "Archive announcement")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements", action = "announcement:edit", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/announcements/{id}/archive")
    public TianquanApiResponse<Map<String, Object>> archiveAnnouncement(@PathVariable long id) {
        return TianquanApiResponse.ok(service.archiveAnnouncement(actorResolver.requireActor(), id));
    }

    @Operation(operationId = "tianquan.announcement.deleteAnnouncement", summary = "Delete announcement")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.announcements", action = "announcement:delete", mode = TianquanDataScope.Mode.WRITE)
    @DeleteMapping("/announcements/{id}")
    public TianquanApiResponse<Void> deleteAnnouncement(@PathVariable long id) {
        service.deleteAnnouncement(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("公告已删除", null);
    }

    @Operation(operationId = "tianquan.announcement.listPortalAnnouncements", summary = "List portal announcements")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/portal/announcements")
    public TianquanApiResponse<Map<String, Object>> listPortalAnnouncements(
            @RequestParam(required = false, defaultValue = "6") Integer limit) {
        return TianquanApiResponse.ok(service.listPortalAnnouncements(actorResolver.requireActor(), limit == null ? 6 : limit));
    }
}

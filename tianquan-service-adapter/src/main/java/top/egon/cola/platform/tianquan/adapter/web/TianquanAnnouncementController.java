package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.AnnouncementApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanAnnouncementController {

    private final AnnouncementApplicationService service;
    private final ActorContextResolver actorResolver;

    public TianquanAnnouncementController(AnnouncementApplicationService service, ActorContextResolver actorResolver) {
        this.service = service;
        this.actorResolver = actorResolver;
    }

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

    @PostMapping("/announcements")
    public TianquanApiResponse<Map<String, Object>> createAnnouncement(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createAnnouncement(actorResolver.requireActor(), body == null ? Map.of() : body));
    }

    @PutMapping("/announcements/{id}")
    public TianquanApiResponse<Map<String, Object>> updateAnnouncement(
            @PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateAnnouncement(actorResolver.requireActor(), id, body == null ? Map.of() : body));
    }

    @PostMapping("/announcements/{id}/publish")
    public TianquanApiResponse<Map<String, Object>> publishAnnouncement(@PathVariable long id) {
        return TianquanApiResponse.ok(service.publishAnnouncement(actorResolver.requireActor(), id));
    }

    @PostMapping("/announcements/{id}/archive")
    public TianquanApiResponse<Map<String, Object>> archiveAnnouncement(@PathVariable long id) {
        return TianquanApiResponse.ok(service.archiveAnnouncement(actorResolver.requireActor(), id));
    }

    @DeleteMapping("/announcements/{id}")
    public TianquanApiResponse<Void> deleteAnnouncement(@PathVariable long id) {
        service.deleteAnnouncement(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("公告已删除", null);
    }

    @GetMapping("/portal/announcements")
    public TianquanApiResponse<Map<String, Object>> listPortalAnnouncements(
            @RequestParam(required = false, defaultValue = "6") Integer limit) {
        return TianquanApiResponse.ok(service.listPortalAnnouncements(actorResolver.requireActor(), limit == null ? 6 : limit));
    }
}

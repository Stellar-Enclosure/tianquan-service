package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.AnnouncementGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

@Service
public class AnnouncementApplicationService {

    private final AnnouncementGateway gateway;

    public AnnouncementApplicationService(AnnouncementGateway gateway) {
        this.gateway = gateway;
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> pageAnnouncements(
            ActorContext actor, String title, String category, String status, TianquanPageQuery pageQuery) {
        return gateway.pageAnnouncements(actor, title, category, status, pageQuery);
    }

    @Transactional
    public Map<String, Object> createAnnouncement(ActorContext actor, Map<String, Object> body) {
        return gateway.createAnnouncement(actor, body);
    }

    @Transactional
    public Map<String, Object> updateAnnouncement(ActorContext actor, long id, Map<String, Object> body) {
        return gateway.updateAnnouncement(actor, id, body);
    }

    @Transactional
    public Map<String, Object> publishAnnouncement(ActorContext actor, long id) {
        return gateway.publishAnnouncement(actor, id);
    }

    @Transactional
    public Map<String, Object> archiveAnnouncement(ActorContext actor, long id) {
        return gateway.archiveAnnouncement(actor, id);
    }

    @Transactional
    public void deleteAnnouncement(ActorContext actor, long id) {
        gateway.deleteAnnouncement(actor, id);
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPortalAnnouncements(ActorContext actor, int limit) {
        return gateway.listPortalAnnouncements(actor, limit);
    }
}

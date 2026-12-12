package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

public interface AnnouncementGateway {
    TianquanPageData<Map<String, Object>> pageAnnouncements(
            ActorContext actor, String title, String category, String status, TianquanPageQuery pageQuery);

    Map<String, Object> createAnnouncement(ActorContext actor, Map<String, Object> body);

    Map<String, Object> updateAnnouncement(ActorContext actor, long id, Map<String, Object> body);

    Map<String, Object> publishAnnouncement(ActorContext actor, long id);

    Map<String, Object> archiveAnnouncement(ActorContext actor, long id);

    void deleteAnnouncement(ActorContext actor, long id);

    Map<String, Object> listPortalAnnouncements(ActorContext actor, int limit);
}

package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

public interface WorkspacePreferenceGateway {
    Map<String, Object> loadWorkspace(ActorContext actor);

    List<Map<String, Object>> addFavorite(ActorContext actor, Map<String, Object> body);

    List<Map<String, Object>> removeFavorite(ActorContext actor, String pageUrl);

    List<Map<String, Object>> recordRecent(ActorContext actor, Map<String, Object> body);
}

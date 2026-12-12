package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.domain.gateway.WorkspacePreferenceGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.List;
import java.util.Map;

@Service
public class WorkspacePreferenceApplicationService {

    private final WorkspacePreferenceGateway gateway;

    public WorkspacePreferenceApplicationService(WorkspacePreferenceGateway gateway) {
        this.gateway = gateway;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> loadWorkspace(ActorContext actor) {
        return gateway.loadWorkspace(actor);
    }

    @Transactional
    public List<Map<String, Object>> addFavorite(ActorContext actor, Map<String, Object> body) {
        return gateway.addFavorite(actor, body);
    }

    @Transactional
    public List<Map<String, Object>> removeFavorite(ActorContext actor, String pageUrl) {
        return gateway.removeFavorite(actor, pageUrl);
    }

    @Transactional
    public List<Map<String, Object>> recordRecent(ActorContext actor, Map<String, Object> body) {
        return gateway.recordRecent(actor, body);
    }
}

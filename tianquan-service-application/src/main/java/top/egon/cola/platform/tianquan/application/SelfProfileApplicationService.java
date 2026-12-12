package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.domain.gateway.SelfProfileGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

@Service
public class SelfProfileApplicationService {

    private final SelfProfileGateway selfProfileGateway;

    public SelfProfileApplicationService(SelfProfileGateway selfProfileGateway) {
        this.selfProfileGateway = selfProfileGateway;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> loadMyProfile(ActorContext actor) {
        return selfProfileGateway.loadMyProfile(actor);
    }

    @Transactional
    public Map<String, Object> updateMyProfile(ActorContext actor, Map<String, Object> body) {
        return selfProfileGateway.updateMyProfile(actor, body);
    }
}

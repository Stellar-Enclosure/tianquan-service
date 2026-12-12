package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

public interface SelfProfileGateway {

    Map<String, Object> loadMyProfile(ActorContext actor);

    Map<String, Object> updateMyProfile(ActorContext actor, Map<String, Object> body);
}

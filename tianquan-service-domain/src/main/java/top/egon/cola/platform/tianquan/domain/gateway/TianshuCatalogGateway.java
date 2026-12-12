package top.egon.cola.platform.tianquan.domain.gateway;

import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

public interface TianshuCatalogGateway {

    Map<String, Object> syncFromTianshu(ActorContext actor);
}

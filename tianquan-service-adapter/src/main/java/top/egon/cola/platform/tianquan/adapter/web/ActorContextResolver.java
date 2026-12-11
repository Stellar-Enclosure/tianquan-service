package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.facade.ActorContext;

@Component
public class ActorContextResolver {

    public ActorContext requireActor() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof ActorContext actor) {
            return actor;
        }
        throw TianquanBizException.unauthorized("请先登录天权统一身份中心");
    }
}

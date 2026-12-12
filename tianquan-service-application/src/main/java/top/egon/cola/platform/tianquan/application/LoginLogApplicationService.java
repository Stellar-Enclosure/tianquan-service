package top.egon.cola.platform.tianquan.application;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;
import top.egon.cola.platform.tianquan.domain.gateway.LoginLogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import java.util.Map;

@Service
public class LoginLogApplicationService {

    private final LoginLogGateway loginLogGateway;

    public LoginLogApplicationService(LoginLogGateway loginLogGateway) {
        this.loginLogGateway = loginLogGateway;
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> queryMyPage(
            ActorContext actor,
            String result,
            String keyword,
            TianquanPageQuery pageQuery
    ) {
        return loginLogGateway.queryMyPage(actor, result, keyword, pageQuery);
    }

    @Transactional(readOnly = true)
    public TianquanPageData<Map<String, Object>> queryAdminPage(
            ActorContext actor,
            String username,
            String channel,
            String result,
            String ipAddress,
            String keyword,
            TianquanPageQuery pageQuery
    ) {
        return loginLogGateway.queryAdminPage(actor, username, channel, result, ipAddress, keyword, pageQuery);
    }
}

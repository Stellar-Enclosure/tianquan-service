package top.egon.cola.platform.tianquan.adapter.security;

import org.springframework.context.annotation.Primary;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.application.AuthApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanCompiledScopeVO;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScopeProvider;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanMeDataScopeVO;
import top.egon.cola.platform.tianquan.facade.ActorContext;
import top.egon.cola.platform.tianquan.facade.MeDataScopeView;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;

/**
 * In-process {@link TianquanDataScopeProvider} for {@code tianquan-service} itself, resolving
 * compiled RBAC3 DataScope directly via {@link AuthApplicationService} without loopback HTTP calls.
 */
@Primary
@Component("tianquanLocalDataScopeProvider")
public class TianquanLocalDataScopeProvider implements TianquanDataScopeProvider {

    private final AuthApplicationService authService;

    public TianquanLocalDataScopeProvider(AuthApplicationService authService) {
        this.authService = authService;
    }

    @Override
    public Optional<TianquanMeDataScopeVO> load(String rawBearerToken, String appCode) {
        ActorContext actor = resolveCurrentActor(rawBearerToken);
        if (actor == null) {
            return Optional.empty();
        }
        if (actor.username() != null && actor.username().startsWith("service:")) {
            return Optional.of(TianquanMeDataScopeVO.serviceAll(
                    actor.tenantId(),
                    actor.tenantCode(),
                    actor.username().substring("service:".length())
            ));
        }
        String effApp = (appCode == null || appCode.isBlank()) ? "tianquan" : appCode.trim();
        MeDataScopeView view = authService.loadMeDataScope(actor, effApp);
        return Optional.of(toVo(view));
    }

    private ActorContext resolveCurrentActor(String rawBearerToken) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.getPrincipal() instanceof ActorContext ctx) {
            return ctx;
        }
        if (rawBearerToken != null && !rawBearerToken.isBlank()) {
            return authService.resolveByToken(rawBearerToken);
        }
        return null;
    }

    private static TianquanMeDataScopeVO toVo(MeDataScopeView v) {
        Map<String, TianquanCompiledScopeVO> menuScopes = new LinkedHashMap<>();
        if (v.menuScopes() != null) {
            v.menuScopes().forEach((k, s) -> menuScopes.put(k,
                    TianquanCompiledScopeVO.of(s.scope(), s.all(), s.selfOnly(), s.orgIds(), s.deptIds())));
        }
        Map<String, TianquanCompiledScopeVO> actionScopes = new LinkedHashMap<>();
        if (v.actionScopes() != null) {
            v.actionScopes().forEach((k, s) -> actionScopes.put(k,
                    TianquanCompiledScopeVO.of(s.scope(), s.all(), s.selfOnly(), s.orgIds(), s.deptIds())));
        }
        return new TianquanMeDataScopeVO(
                v.tenantId(),
                v.tenantCode(),
                v.superAdmin(),
                false,
                v.userId(),
                v.staffId(),
                v.username(),
                v.realName(),
                v.orgId(),
                v.deptId(),
                v.extraDeptIds(),
                v.ancestorOrgIds(),
                v.ancestorDeptIds(),
                v.roleCodes() == null ? new LinkedHashSet<>() : new LinkedHashSet<>(v.roleCodes()),
                v.subscribedApps() == null ? new LinkedHashSet<>() : new LinkedHashSet<>(v.subscribedApps()),
                v.pageCodes() == null ? new LinkedHashSet<>() : new LinkedHashSet<>(v.pageCodes()),
                v.actionCodes() == null ? new LinkedHashSet<>() : new LinkedHashSet<>(v.actionCodes()),
                menuScopes,
                actionScopes
        );
    }
}

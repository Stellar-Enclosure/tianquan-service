package top.egon.cola.platform.tianquan.auth.starter.datascope;

import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthProperties;

import java.lang.reflect.Method;
import java.util.Optional;

/**
 * Spring AOP {@link MethodInterceptor} enforcing {@link TianquanDataScope} annotations.
 * Resolves the actor's compiled DataScope snapshot, enforces menu/action grants, and binds
 * {@link TianquanDataScopeContext} (plus MP-SDJ {@code EgonColaDataScopeContext} when available).
 */
@Slf4j
public class TianquanDataScopeMethodInterceptor implements MethodInterceptor {

    private static final boolean SERVLET_WEB_PRESENT = ClassUtils.isPresent(
            "org.springframework.web.context.request.ServletRequestAttributes",
            TianquanDataScopeMethodInterceptor.class.getClassLoader()
    );

    private final ObjectProvider<TianquanDataScopeProvider> providerObjectProvider;
    private final ObjectProvider<TianquanAuthProperties> propertiesObjectProvider;

    public TianquanDataScopeMethodInterceptor(
            ObjectProvider<TianquanDataScopeProvider> providerObjectProvider,
            ObjectProvider<TianquanAuthProperties> propertiesObjectProvider
    ) {
        this.providerObjectProvider = providerObjectProvider;
        this.propertiesObjectProvider = propertiesObjectProvider;
    }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        TianquanDataScope annotation = resolveAnnotation(invocation);
        if (annotation == null) {
            return invocation.proceed();
        }
        if (annotation.mode() == TianquanDataScope.Mode.UNSCOPED) {
            try (TianquanDataScopeContext.ScopeToken ignored = TianquanDataScopeContext.openUnscoped()) {
                return invocation.proceed();
            }
        }

        TianquanMeDataScopeVO actor = resolveActor(annotation);
        if (actor == null) {
            // No Tianquan actor context (e.g. legacy Jianshen mock tests or direct internal bean invocation)
            return invocation.proceed();
        }

        String menu = annotation.menu() == null ? "" : annotation.menu().trim();
        String[] fallbackMenus = annotation.fallbackMenus();
        String action = annotation.action() == null ? "" : annotation.action().trim();
        String[] fallbackActions = annotation.fallbackActions();

        if (!actor.superAdmin() && !actor.serviceAccount()) {
            if (annotation.enforceMenu() && !menu.isEmpty() && !actor.hasAnyPage(menu, fallbackMenus)) {
                throw new TianquanDataScopeAccessDeniedException(
                        "DATA_SCOPE_MENU_FORBIDDEN",
                        "当前账号缺少页面权限: " + menu
                );
            }
            if (annotation.enforceAction() && !action.isEmpty() && !actor.hasAnyAction(action, fallbackActions)) {
                throw new TianquanDataScopeAccessDeniedException(
                        "DATA_SCOPE_ACTION_FORBIDDEN",
                        "当前账号缺少操作权限: " + action
                );
            }
        }

        TianquanCompiledScopeVO queryScope = (actor.superAdmin() || actor.serviceAccount() || menu.isEmpty())
                ? TianquanCompiledScopeVO.allScope()
                : actor.resolveMenuScope(menu, fallbackMenus);

        TianquanCompiledScopeVO actionScope;
        if (actor.superAdmin() || actor.serviceAccount()) {
            actionScope = TianquanCompiledScopeVO.allScope();
        } else if (!action.isEmpty() || (fallbackActions != null && fallbackActions.length > 0)) {
            actionScope = actor.resolveActionScope(action, fallbackActions, menu, fallbackMenus);
        } else {
            actionScope = queryScope;
        }

        if (annotation.mode() == TianquanDataScope.Mode.WRITE && actionScope.deny()) {
            throw new TianquanDataScopeAccessDeniedException(
                    "DATA_SCOPE_WRITE_FORBIDDEN",
                    "当前数据权限范围不允许执行写操作"
            );
        }

        try (TianquanDataScopeContext.ScopeToken ignored =
                     TianquanDataScopeContext.openScope(actor, queryScope, actionScope, menu, action)) {
            return invocation.proceed();
        }
    }

    private TianquanDataScope resolveAnnotation(MethodInvocation invocation) {
        Object target = invocation.getThis();
        Class<?> targetClass = target != null ? AopUtils.getTargetClass(target) : invocation.getMethod().getDeclaringClass();
        Method specificMethod = AopUtils.getMostSpecificMethod(invocation.getMethod(), targetClass);
        TianquanDataScope onMethod = AnnotatedElementUtils.findMergedAnnotation(specificMethod, TianquanDataScope.class);
        if (onMethod != null) {
            return onMethod;
        }
        return AnnotatedElementUtils.findMergedAnnotation(targetClass, TianquanDataScope.class);
    }

    private TianquanMeDataScopeVO resolveActor(TianquanDataScope annotation) {
        TianquanMeDataScopeVO existing = TianquanDataScopeContext.currentActor();
        if (existing != null) {
            return existing;
        }
        if (!SERVLET_WEB_PRESENT) {
            return null;
        }
        String bearer = extractCurrentRequestBearer();
        if (bearer == null || bearer.isBlank()) {
            return null;
        }
        TianquanDataScopeProvider provider = providerObjectProvider.getIfAvailable();
        if (provider == null) {
            return null;
        }
        TianquanAuthProperties props = propertiesObjectProvider.getIfAvailable();
        String effApp = (annotation.appCode() != null && !annotation.appCode().isBlank())
                ? annotation.appCode().trim()
                : (props != null ? props.getDataScope().getAppCode() : "");
        try {
            Optional<TianquanMeDataScopeVO> loaded = provider.load(bearer, effApp);
            return loaded.orElse(null);
        } catch (RuntimeException ex) {
            boolean failClosed = props == null || props.getDataScope().isFailClosed();
            if (failClosed) {
                throw ex;
            }
            log.warn("Failed to lazily resolve Tianquan DataScope (failClosed=false): {}", ex.getMessage());
            return null;
        }
    }

    private static String extractCurrentRequestBearer() {
        var attrs = RequestContextHolder.getRequestAttributes();
        if (!(attrs instanceof ServletRequestAttributes servletAttrs)) {
            return null;
        }
        HttpServletRequest req = servletAttrs.getRequest();
        if (req == null) {
            return null;
        }
        String header = req.getHeader("Authorization");
        if (header != null && header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = header.substring(7).trim();
            return token.isEmpty() ? null : token;
        }
        return null;
    }
}

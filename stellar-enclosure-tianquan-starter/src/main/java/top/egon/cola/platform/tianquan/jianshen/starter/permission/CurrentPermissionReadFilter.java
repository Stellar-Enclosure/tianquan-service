package top.egon.cola.platform.tianquan.jianshen.starter.permission;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.filter.OncePerRequestFilter;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient.AuthorizationUnavailableException;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3AuthenticationToken;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedUserTokenCarrier;

import java.io.IOException;
import java.time.Duration;
import java.util.function.LongSupplier;

/** Enabled only in Tian's servlet chain for its exact immutable permission projection. */
public final class CurrentPermissionReadFilter extends OncePerRequestFilter {
    public static final String PATH = "/api/v1/authorization/effective-permissions";
    public static final String RESOURCE_KEY = "tianshu.api.authorization.current";
    public static final Duration MAX_FETCH = Duration.ofSeconds(12);
    private static final Duration OUTER_TARGET = Duration.ofSeconds(14);
    private static final Duration AUDIT_RESERVE = Duration.ofSeconds(2);
    private static final String WINDOW = CurrentPermissionReadFilter.class.getName() + ".window";
    private static final String LOADED = CurrentPermissionReadFilter.class.getName() + ".loaded";
    private static final String AUTHORIZED = CurrentPermissionReadFilter.class.getName() + ".authorized";

    private final Duration limit;
    private final LongSupplier ticker;

    public CurrentPermissionReadFilter(Duration limit) {
        this(limit, System::nanoTime);
    }

    CurrentPermissionReadFilter(Duration limit, LongSupplier ticker) {
        if (limit == null || limit.isZero() || limit.isNegative() || limit.compareTo(MAX_FETCH) > 0) {
            throw new IllegalArgumentException("CURRENT_PERMISSION_READ_TIMEOUT_INVALID");
        }
        this.limit = limit;
        this.ticker = ticker;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        request.setAttribute(WINDOW, new ReadWindowBO(limit, ticker, ticker.getAsLong()));
        try {
            chain.doFilter(request, response);
        } finally {
            request.removeAttribute(AUTHORIZED);
            request.removeAttribute(LOADED);
            request.removeAttribute(WINDOW);
        }
    }

    /** Null selects the existing authorization path. An exhausted selected read fails closed. */
    public static Duration fetchBudget(HttpServletRequest request) {
        var window = window(request);
        if (window == null) return null;
        long available = OUTER_TARGET.minus(AUDIT_RESERVE).toNanos() - window.elapsedNanos();
        if (available <= 0) throw unavailable();
        return Duration.ofNanos(Math.min(window.limit().toNanos(), available));
    }

    /** Called only after the bearer filter has verified the issuer and built the enhanced USER authentication. */
    public static void loaded(HttpServletRequest request, Rbac3AuthenticationToken authentication) {
        if (window(request) != null) request.setAttribute(LOADED, authentication);
    }

    static HttpServletRequest verifiedRequest(String key, Authentication authentication) {
        if (!RESOURCE_KEY.equals(key)
                || !(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes)) return null;
        var request = attributes.getRequest();
        if (window(request) == null) return null;
        if (request.getAttribute(LOADED) != authentication) throw unavailable();
        try { VerifiedUserTokenCarrier.current(request); }
        catch (IllegalStateException missingProof) { throw unavailable(); }
        return request;
    }

    static void authorized(HttpServletRequest request, Authentication authentication) {
        request.setAttribute(AUTHORIZED, authentication);
    }

    static void requireAuthorizedView(HttpServletRequest request, String key, Authentication authentication) {
        var window = window(request);
        if (window != null && RESOURCE_KEY.equals(key)
                && (request.getAttribute(AUTHORIZED) != authentication
                    || window.elapsedNanos() >= OUTER_TARGET.toNanos())) throw unavailable();
    }

    private static ReadWindowBO window(HttpServletRequest request) {
        return matches(request) && request.getAttribute(WINDOW) instanceof ReadWindowBO value ? value : null;
    }

    private static boolean matches(HttpServletRequest request) {
        return request.getDispatcherType() == DispatcherType.REQUEST && "GET".equals(request.getMethod())
                && PATH.equals(request.getRequestURI()) && request.getQueryString() == null
                && request.getLocalPort() != TenantIngressProperties.PORT
                && TenantIngressRequestContextVO.find(request).isEmpty();
    }

    private static AuthorizationUnavailableException unavailable() {
        return new AuthorizationUnavailableException("TIANQUAN_JIANSHEN_AUTHORIZATION_UNAVAILABLE");
    }

    private record ReadWindowBO(Duration limit, LongSupplier ticker, long startedAt) {
        long elapsedNanos() { return ticker.getAsLong() - startedAt; }
    }
}

package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import org.springframework.http.HttpHeaders;
import org.springframework.web.filter.OncePerRequestFilter;

import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressErrorEnum.APP_DISABLED;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressErrorEnum.IDENTITY_MISMATCH;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressErrorEnum.MALFORMED;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressErrorEnum.NOT_FOUND;
import static top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressErrorEnum.UNTRUSTED;

/** Authorizes the original transport and binds a single local snapshot before Spring Security. */
public final class TenantIngressContextFilter extends OncePerRequestFilter {
    private static final String TENANT = "X-Stellar-Tenant-Id";
    private static final String APP = "X-Stellar-App-Code";
    private static final String REVISION = "X-Stellar-Entry-Revision";
    private static final List<String> RESERVED = List.of(TENANT, APP, REVISION);
    private final TenantIngressProperties properties;
    private final TenantIngressSnapshotLeaseStore store;
    private final TenantIngressErrorWriter errors;
    private final TenantIngressPeerPolicy peers;
    private final TenantIngressControlAuthentication control;

    public TenantIngressContextFilter(TenantIngressProperties properties, TenantIngressSnapshotLeaseStore store,
            TenantIngressErrorWriter errors) {
        this(properties, store, errors, null);
    }

    TenantIngressContextFilter(TenantIngressProperties properties, TenantIngressSnapshotLeaseStore store,
            TenantIngressErrorWriter errors, TenantIngressControlAuthentication control) {
        this.properties = properties;
        this.store = store;
        this.errors = errors;
        this.peers = new TenantIngressPeerPolicy(properties.getTrustedPeerCidrs());
        this.control = control;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain next)
            throws ServletException, IOException {
        TenantIngressTransportVO transport = TenantIngressTransportVO.find(request);
        if (transport == null || !transport.tenantConnector()) {
            List<String> authorities = transport == null ? Collections.list(request.getHeaders("Host"))
                    : transport.rawAuthorities();
            if (authorities.stream().anyMatch(TenantIngressFormats::targetsNewHost)
                    || RESERVED.stream().anyMatch(name -> request.getHeaders(name).hasMoreElements())
                    || TenantIngressProbeGrantVO.present(request)
                    || TenantIngressPreloadControlEndpoint.controlPath(request.getRequestURI())
                    || TenantIngressRoutePolicy.isConfig(request.getRequestURI())
                    || TenantIngressRoutePolicy.REJECT.equals(request.getRequestURI())
                    || (transport == null ? request.getLocalPort() : transport.socketLocalPort()) == TenantIngressProperties.PORT) {
                errors.write(request, response, UNTRUSTED);
                return;
            }
            next.doFilter(request, response);
            return;
        }
        if (!properties.isEnabled() || transport.socketLocalPort() != TenantIngressProperties.PORT
                || !peers.allows(transport.socketPeerAddress())) {
            errors.write(request, response, UNTRUSTED);
            return;
        }
        String path = request.getRequestURI();
        if (TenantIngressRoutePolicy.REJECT.equals(path) || TenantIngressPreloadControlEndpoint.controlPath(path)) {
            errors.write(request, response, NOT_FOUND);
            return;
        }
        if (RESERVED.stream().anyMatch(name -> !request.getHeaders(name).hasMoreElements())) {
            errors.write(request, response, UNTRUSTED);
            return;
        }
        TenantIngressRequestContextVO context;
        try {
            context = admit(request, response, transport.rawAuthorities(), path);
        } catch (IllegalArgumentException invalid) {
            errors.write(request, response, MALFORMED);
            return;
        }
        if (context != null) {
            TenantIngressRequestContextVO.bind(request, context);
            TenantIngressErrorWriter.bind(request, errors);
            if (TenantIngressProbeGrantVO.present(request)) {
                response.setHeader(TenantIngressProbeGrantVO.ECHO_NONCE_HEADER,
                        request.getHeader(TenantIngressProbeGrantVO.NONCE_HEADER));
                response.setHeader(REVISION, context.revision());
                response.setHeader(TenantIngressProbeGrantVO.ECHO_DIGEST_HEADER, context.digest());
                response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                next.doFilter(new ProbeRequest(request), response);
            } else {
                next.doFilter(request, response);
            }
        }
    }

    private TenantIngressRequestContextVO admit(HttpServletRequest request, HttpServletResponse response,
            List<String> authorities, String path) throws IOException {
        if (!TenantIngressRoutePolicy.safe(path)) {
            throw new IllegalArgumentException("Invalid tenant ingress path");
        }
        if (authorities.size() != 1) {
            throw new IllegalArgumentException("Invalid tenant ingress authority count");
        }
        String authority = authorities.getFirst();
        if (!TenantIngressFormats.targetsNewHost(authority)) {
            errors.write(request, response, NOT_FOUND);
            return null;
        }
        String host = TenantIngressFormats.httpsHost(authority);
        String tenant = readSingle(request, TENANT);
        String app = readSingle(request, APP);
        String revision = readSingle(request, REVISION);
        TenantIngressFormats.positiveLong(tenant);
        long revisionNumber = TenantIngressFormats.positiveLong(revision);
        if (!TenantIngressFormats.app(app)) {
            throw new IllegalArgumentException("Invalid tenant ingress application");
        }
        boolean probing = TenantIngressProbeGrantVO.present(request);
        var probe = probing ? authorizeProbe(request, response, path, app) : null;
        if (probing && probe == null) {
            return null;
        }
        var found = probing ? store.lookupForProbe(host, revisionNumber) : store.lookup(host, revisionNumber);
        if (found.error() != null) {
            errors.write(request, response, found.error());
            return null;
        }
        var material = found.material();
        String boundHost = TenantIngressFormats.AUTH_APP.equals(app) ? material.authHost() : material.host();
        if (!host.equals(boundHost) || !material.identityTenantId().equals(tenant)) {
            errors.write(request, response, IDENTITY_MISMATCH);
            return null;
        }
        if (!"portal".equals(app) && TenantIngressRoutePolicy.portalBackendPath(path)) {
            errors.write(request, response, IDENTITY_MISMATCH);
            return null;
        }
        var route = TenantIngressRoutePolicy.route(properties.allReceivers(), app, request.getMethod(), path);
        if (route == null) {
            boolean wrongApp = TenantIngressRoutePolicy.routeForAnotherApp(
                    properties.allReceivers(), app, request.getMethod(), path);
            errors.write(request, response, wrongApp ? IDENTITY_MISMATCH : NOT_FOUND);
            return null;
        }
        var appBinding = material.apps().get(app);
        if (appBinding == null || !appBinding.enabled()) {
            errors.write(request, response, APP_DISABLED);
            return null;
        }
        if (!appBinding.routes().contains(route.manifestPath())) {
            errors.write(request, response, NOT_FOUND);
            return null;
        }
        if (route.kind() == TenantIngressRouteKindEnum.PUBLIC_CONFIG && request.getQueryString() != null) {
            throw new IllegalArgumentException("Tenant ingress configuration cannot have a query");
        }
        if (probe != null && (!found.digest().equals(probe.digest()) || !control.useProbeNonce(probe))) {
            errors.write(request, response, UNTRUSTED);
            return null;
        }
        return new TenantIngressRequestContextVO(host, app, revision, found.digest(), route.kind(), material);
    }

    private TenantIngressProbeGrantVO authorizeProbe(HttpServletRequest request, HttpServletResponse response,
            String path, String app) throws IOException {
        if (control == null) {
            errors.write(request, response, UNTRUSTED);
            return null;
        }
        var route = TenantIngressRoutePolicy.route(properties.allReceivers(), app, request.getMethod(), path);
        if (!TenantIngressProbeGrantVO.permittedRoute(request, route)) {
            errors.write(request, response, NOT_FOUND);
            return null;
        }
        var probe = TenantIngressProbeGrantVO.parse(request);
        if (!probe.freshAt(control.clock().instant())) {
            errors.write(request, response, UNTRUSTED);
            return null;
        }
        var outcome = control.authenticate(Collections.list(request.getHeaders(HttpHeaders.AUTHORIZATION)),
                TenantIngressControlAuthentication.PROBE_SCOPE);
        switch (outcome) {
            case AUTHORIZED -> { return probe; }
            case UNAUTHENTICATED -> {
                response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
                response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            }
            case FORBIDDEN -> errors.write(request, response, UNTRUSTED);
            case UNAVAILABLE -> errors.write(request, response, TenantIngressErrorEnum.SNAPSHOT_UNAVAILABLE);
        }
        return null;
    }

    private static String readSingle(HttpServletRequest request, String name) {
        List<String> values = Collections.list(request.getHeaders(name));
        if (values.size() != 1) {
            throw new IllegalArgumentException("Invalid tenant ingress header count");
        }
        return values.getFirst();
    }

    /** The real OAuth/config handler receives the pinned ingress context without a second SERVICE authentication. */
    private static final class ProbeRequest extends HttpServletRequestWrapper {
        private ProbeRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getHeader(String name) {
            return consumed(name) ? null : super.getHeader(name);
        }

        @Override
        public Enumeration<String> getHeaders(String name) {
            return consumed(name) ? Collections.emptyEnumeration() : super.getHeaders(name);
        }

        @Override
        public Enumeration<String> getHeaderNames() {
            var names = super.getHeaderNames();
            return names == null ? Collections.emptyEnumeration() : Collections.enumeration(Collections.list(names).stream()
                    .filter(name -> !consumed(name)).toList());
        }

        @Override
        public long getDateHeader(String name) {
            return consumed(name) ? -1 : super.getDateHeader(name);
        }

        @Override
        public int getIntHeader(String name) {
            return consumed(name) ? -1 : super.getIntHeader(name);
        }

        private static boolean consumed(String name) {
            return HttpHeaders.AUTHORIZATION.equalsIgnoreCase(name)
                    || TenantIngressProbeGrantVO.REQUEST_HEADERS.stream().anyMatch(name::equalsIgnoreCase);
        }
    }
}

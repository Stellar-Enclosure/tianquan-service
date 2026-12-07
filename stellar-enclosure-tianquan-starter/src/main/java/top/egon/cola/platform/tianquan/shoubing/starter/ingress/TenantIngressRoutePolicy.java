package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class TenantIngressRoutePolicy {
    static final String REJECT = "/internal/public/tenant-ingress/reject";
    static final String CONFIG_PREFIX = "/internal/public/tenant-ingress/config/";
    private static final String PORTAL_DIRECTORY = "/api/v1/portal/applications";
    private static final String PORTAL_PROFILE = "/api/v1/portal/profile";
    private static final String PORTAL_AVATAR = "/api/v1/portal/files/avatar";
    private static final Set<String> GET_HEAD = Set.of("GET", "HEAD");
    private static final Set<String> GET_OPTIONS = Set.of("GET", "OPTIONS");
    private static final Set<String> API_METHODS = Set.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS");
    private static final Map<String, Set<String>> PROTOCOL = Map.ofEntries(
            Map.entry("/login", Set.of("GET", "HEAD", "POST")),
            Map.entry("/logout", Set.of("GET", "HEAD", "POST")),
            Map.entry("/password-change", Set.of("GET", "HEAD", "POST")),
            Map.entry("/consent", GET_HEAD),
            Map.entry("/oauth2/authorize", Set.of("GET", "POST")),
            Map.entry("/oauth2/token", Set.of("POST", "OPTIONS")),
            Map.entry("/oauth2/revoke", Set.of("POST")),
            Map.entry("/.well-known/openid-configuration", GET_OPTIONS),
            Map.entry("/.well-known/jwks.json", GET_OPTIONS),
            Map.entry("/.well-known/oauth-authorization-server", Set.of("GET")),
            Map.entry("/userinfo", GET_OPTIONS));
    private static final Map<String, String> SHORT_CODES = Map.of(
            "portal", "portal", "tianquan-jianshen", "jianshen", "yuheng", "yuheng", "tianshu", "tianshu");
    private static final Pattern UNSAFE = Pattern.compile(
            "(?i)%2f|%5c|%25|%2e|%00|%3b|[\\\\;\\x00-\\x20\\x7f]|//|(?:^|/)\\.{1,2}(?:/|$)");

    private TenantIngressRoutePolicy() { }

    static String shortCode(String appCode) {
        return SHORT_CODES.get(appCode);
    }

    static String configPath(String appCode) {
        String shortCode = shortCode(appCode);
        return shortCode == null ? null : CONFIG_PREFIX + shortCode + ".js";
    }

    static Set<String> permittedManifestPaths(String appCode) {
        if (TenantIngressFormats.AUTH_APP.equals(appCode)) {
            return PROTOCOL.keySet();
        }
        Set<String> business = "portal".equals(appCode) ? Set.of(PORTAL_DIRECTORY, PORTAL_PROFILE, PORTAL_AVATAR)
                : Set.of("/api");
        var paths = new java.util.HashSet<>(business);
        paths.add(configPath(appCode));
        return Set.copyOf(paths);
    }

    static boolean isConfig(String path) {
        return SHORT_CODES.keySet().stream().map(TenantIngressRoutePolicy::configPath).anyMatch(path::equals);
    }

    static boolean safe(String path) {
        return path != null && path.startsWith("/") && !UNSAFE.matcher(path).find();
    }

    static boolean portalBackendPath(String path) {
        return PORTAL_DIRECTORY.equals(path) || PORTAL_PROFILE.equals(path) || segmentPrefix(path, PORTAL_AVATAR);
    }

    static boolean routeForAnotherApp(java.util.List<TenantIngressReceiverEnum> receivers, String app, String method, String path) {
        for (TenantIngressReceiverEnum receiver : receivers) {
            if (routeForAnotherApp(receiver, app, method, path)) {
                return true;
            }
        }
        return false;
    }

    static boolean routeForAnotherApp(TenantIngressReceiverEnum receiver, String app, String method, String path) {
        return TenantIngressFormats.WEB_APPS.stream().filter(candidate -> !candidate.equals(app))
                .anyMatch(candidate -> route(receiver, candidate, method, path) != null);
    }

    static RouteVO route(java.util.List<TenantIngressReceiverEnum> receivers, String app, String method, String path) {
        for (TenantIngressReceiverEnum receiver : receivers) {
            RouteVO matched = route(receiver, app, method, path);
            if (matched != null) {
                return matched;
            }
        }
        return null;
    }

    static RouteVO route(TenantIngressReceiverEnum receiver, String app, String method, String path) {
        if (TenantIngressFormats.AUTH_APP.equals(app)) {
            return receiver == TenantIngressReceiverEnum.SHOUBING
                    && PROTOCOL.getOrDefault(path, Set.of()).contains(method)
                    ? new RouteVO(TenantIngressRouteKindEnum.OAUTH_PROTOCOL, path) : null;
        }
        if (receiver == TenantIngressReceiverEnum.TIANSHU && path.equals(configPath(app)) && GET_HEAD.contains(method)) {
            return new RouteVO(TenantIngressRouteKindEnum.PUBLIC_CONFIG, path);
        }
        if ("portal".equals(app)) {
            return portal(receiver, method, path);
        }
        if (matchesBusinessReceiver(receiver, app) && API_METHODS.contains(method) && segmentPrefix(path, "/api")) {
            return new RouteVO(TenantIngressRouteKindEnum.BUSINESS, "/api");
        }
        return null;
    }

    private static RouteVO portal(TenantIngressReceiverEnum receiver, String method, String path) {
        return switch (receiver) {
            case JIANSHEN -> "GET".equals(method) && PORTAL_DIRECTORY.equals(path)
                    ? new RouteVO(TenantIngressRouteKindEnum.BUSINESS, PORTAL_DIRECTORY) : null;
            case SHOUBING -> Set.of("GET", "PATCH").contains(method) && PORTAL_PROFILE.equals(path)
                    ? new RouteVO(TenantIngressRouteKindEnum.BUSINESS, PORTAL_PROFILE) : null;
            case YAOGUANG -> (PORTAL_AVATAR.equals(path) && "POST".equals(method)
                    || segmentPrefix(path, PORTAL_AVATAR) && path.length() > PORTAL_AVATAR.length() + 1
                    && path.indexOf('/', PORTAL_AVATAR.length() + 1) < 0 && "GET".equals(method))
                    ? new RouteVO(TenantIngressRouteKindEnum.BUSINESS, PORTAL_AVATAR) : null;
            default -> null;
        };
    }

    private static boolean matchesBusinessReceiver(TenantIngressReceiverEnum receiver, String app) {
        return switch (receiver) {
            case JIANSHEN -> "tianquan-jianshen".equals(app);
            case YUHENG -> "yuheng".equals(app);
            case TIANSHU -> "tianshu".equals(app);
            default -> false;
        };
    }

    private static boolean segmentPrefix(String path, String prefix) {
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }

    record RouteVO(TenantIngressRouteKindEnum kind, String manifestPath) { }
}

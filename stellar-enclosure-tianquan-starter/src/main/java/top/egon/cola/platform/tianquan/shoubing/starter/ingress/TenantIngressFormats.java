package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

public final class TenantIngressFormats {
    static final String SUFFIX = ".stellar.k8s.internal.egon.top";
    static final String AUTH_APP = "tianquan-shoubing";
    static final Set<String> WEB_APPS = Set.of("portal", "tianquan-jianshen", "yuheng", "tianshu");
    private static final Set<String> RESERVED_CODES = Set.of("portal", "protal", "jianshen", "yuheng",
            "tianshu", "auth", "admin", "api", "www", "test", "shoubing");
    private static final Pattern SLUG = Pattern.compile("[a-z][a-z0-9]*(?:-[a-z0-9]+)*");
    private static final Pattern DECIMAL = Pattern.compile("[1-9][0-9]{0,18}");
    private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");

    private TenantIngressFormats() { }

    static boolean entryHost(String host) {
        if (host == null || !host.endsWith(SUFFIX)) {
            return false;
        }
        String code = host.substring(0, host.length() - SUFFIX.length());
        return slug(code) || code.startsWith("auth-") && slug(code.substring("auth-".length()));
    }

    public static boolean appHost(String host) {
        if (host == null || !host.endsWith(SUFFIX)) {
            return false;
        }
        String code = host.substring(0, host.length() - SUFFIX.length());
        return !code.startsWith("auth-") && !RESERVED_CODES.contains(code) && slug(code);
    }

    public static boolean humanIssuer(URI issuer) {
        if (issuer == null || issuer.getHost() == null || !issuer.getHost().startsWith("auth-")) {
            return false;
        }
        return appHost(issuer.getHost().substring("auth-".length()))
                && issuer.toASCIIString().equals("https://" + issuer.getHost());
    }

    static boolean targetsNewHost(String authority) {
        if (authority == null) {
            return false;
        }
        for (String part : authority.split(",")) {
            String value = part.strip().toLowerCase(Locale.ROOT);
            int colon = value.indexOf(':');
            String host = colon < 0 ? value : value.substring(0, colon);
            if (entryHost(host) || host.endsWith(".") && entryHost(host.substring(0, host.length() - 1))) {
                return true;
            }
        }
        return false;
    }

    static String httpsHost(String authority) {
        String host = authority.endsWith(":443") ? authority.substring(0, authority.length() - 4) : authority;
        if (!entryHost(host)) {
            throw new IllegalArgumentException("Invalid tenant ingress authority");
        }
        return host;
    }

    static boolean slug(String code) {
        return code.length() >= 3 && code.length() <= 32 && SLUG.matcher(code).matches();
    }

    static boolean app(String appCode) {
        return AUTH_APP.equals(appCode) || WEB_APPS.contains(appCode);
    }

    public static long positiveLong(String value) {
        if (value == null || !DECIMAL.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid tenant ingress decimal");
        }
        return Long.parseLong(value);
    }

    static void requireDigest(String value) {
        if (value == null || !DIGEST.matcher(value).matches()) {
            throw new IllegalArgumentException("Invalid tenant ingress digest");
        }
    }
}

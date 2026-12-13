package top.egon.cola.platform.tianquan.auth.starter;

import java.util.Locale;

/**
 * Normalizes login/device channel identifiers into deterministic Redis Hash field names
 * for {@code tq:auth:sess:{tid}:{uid}}.
 */
public final class TianquanChannelNormalizer {

    public static final String CHANNEL_WEB = "web";
    public static final String CHANNEL_APP = "app";
    public static final String CHANNEL_H5 = "h5";
    public static final String CHANNEL_MINI = "mini";

    private TianquanChannelNormalizer() {
    }

    public static String normalize(String rawChannel) {
        if (rawChannel == null || rawChannel.isBlank()) {
            return CHANNEL_WEB;
        }
        String upper = rawChannel.trim().toUpperCase(Locale.ROOT);
        return switch (upper) {
            case "BROWSER", "WEB", "PC", "PORTAL" -> CHANNEL_WEB;
            case "APP", "MOBILE", "IOS", "ANDROID" -> CHANNEL_APP;
            case "H5", "MOBILE_WEB", "WAP" -> CHANNEL_H5;
            case "MINI", "MINIPROGRAM", "WECHAT_MINI" -> CHANNEL_MINI;
            default -> {
                String cleaned = rawChannel.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_-]", "");
                yield cleaned.isEmpty() ? CHANNEL_WEB : (cleaned.length() > 32 ? cleaned.substring(0, 32) : cleaned);
            }
        };
    }
}

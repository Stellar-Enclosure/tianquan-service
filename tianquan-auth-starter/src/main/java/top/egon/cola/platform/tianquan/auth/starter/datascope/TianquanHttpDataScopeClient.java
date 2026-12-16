package top.egon.cola.platform.tianquan.auth.starter.datascope;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import top.egon.cola.platform.tianquan.auth.starter.TianquanAuthProperties;
import top.egon.cola.platform.tianquan.auth.starter.TianquanJwtVerifier;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * HTTP client fetching compiled RBAC3 DataScope snapshots from Tianquan {@code GET /api/v1/tianquan/me/data-scope},
 * with short TTL in-memory caching keyed by token SHA-256 + appCode.
 */
@Slf4j
public class TianquanHttpDataScopeClient implements TianquanDataScopeProvider {

    private static final int MAX_CACHE_ENTRIES = 2048;

    private record CacheEntry(TianquanMeDataScopeVO value, Instant expiresAt) {
    }

    private final TianquanAuthProperties properties;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private final Clock clock;
    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    public TianquanHttpDataScopeClient(
            TianquanAuthProperties properties,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.httpClient = TianquanJwtVerifier.buildHttpClient(properties.getTrustCertPath());
    }

    @Override
    public Optional<TianquanMeDataScopeVO> load(String rawBearerToken, String appCode) {
        if (rawBearerToken == null || rawBearerToken.isBlank()) {
            return Optional.empty();
        }
        String token = rawBearerToken.trim();
        if (token.regionMatches(true, 0, "Bearer ", 0, 7)) {
            token = token.substring(7).trim();
        }
        if (token.isEmpty()) {
            return Optional.empty();
        }
        String effAppCode = (appCode != null && !appCode.isBlank())
                ? appCode.trim()
                : (properties.getDataScope().getAppCode() == null ? "" : properties.getDataScope().getAppCode().trim());

        Duration ttl = properties.getDataScope().getCacheTtl();
        boolean cacheEnabled = ttl != null && !ttl.isZero() && !ttl.isNegative();
        Instant now = clock.instant();
        String cacheKey = sha256Hex(token) + "|" + effAppCode;

        if (cacheEnabled) {
            CacheEntry cached = cache.get(cacheKey);
            if (cached != null && now.isBefore(cached.expiresAt())) {
                return Optional.of(cached.value());
            }
        }

        String baseUrl = properties.resolveBaseUrl();
        String uriStr = baseUrl + "/api/v1/tianquan/me/data-scope"
                + (effAppCode.isEmpty() ? "" : "?appCode=" + URLEncoder.encode(effAppCode, StandardCharsets.UTF_8));

        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(uriStr))
                    .header("Authorization", "Bearer " + token)
                    .header("Accept", "application/json")
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() == 401 || response.statusCode() == 403) {
                log.debug("Tianquan /me/data-scope returned HTTP {} for appCode={}", response.statusCode(), effAppCode);
                return Optional.empty();
            }
            if (response.statusCode() != 200) {
                throw new IllegalStateException("Tianquan /me/data-scope returned HTTP " + response.statusCode());
            }
            JsonNode root = objectMapper.readTree(response.body());
            if (!root.path("success").asBoolean(false) || root.path("data").isMissingNode() || root.path("data").isNull()) {
                return Optional.empty();
            }
            TianquanMeDataScopeVO parsed = parseDataScope(root.path("data"));
            if (cacheEnabled) {
                if (cache.size() >= MAX_CACHE_ENTRIES) {
                    cache.clear();
                }
                cache.put(cacheKey, new CacheEntry(parsed, now.plus(ttl)));
            }
            return Optional.of(parsed);
        } catch (RuntimeException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to fetch Tianquan /me/data-scope from " + uriStr, ex);
        }
    }

    @Override
    public void invalidateCache() {
        cache.clear();
    }

    public static TianquanMeDataScopeVO parseDataScope(JsonNode data) {
        long tenantId = data.path("tenantId").asLong(0L);
        String tenantCode = textOrEmpty(data.get("tenantCode"));
        boolean superAdmin = data.path("superAdmin").asBoolean(false);
        Long userId = longOrNull(data.get("userId"));
        Long staffId = longOrNull(data.get("staffId"));
        String username = textOrEmpty(data.get("username"));
        String realName = textOrEmpty(data.get("realName"));
        if (realName.isEmpty()) {
            realName = username;
        }
        Long orgId = longOrNull(data.get("orgId"));
        Long deptId = longOrNull(data.get("deptId"));
        List<Long> extraDeptIds = toLongList(data.get("extraDeptIds"));
        List<Long> ancestorOrgIds = toLongList(data.get("ancestorOrgIds"));
        List<Long> ancestorDeptIds = toLongList(data.get("ancestorDeptIds"));
        Set<String> roleCodes = toStringSet(data.get("roleCodes"));
        Set<String> subscribedApps = toStringSet(data.get("subscribedApps"));
        Set<String> pageCodes = toStringSet(data.get("pageCodes"));
        Set<String> actionCodes = toStringSet(data.get("actionCodes"));
        Map<String, TianquanCompiledScopeVO> menuScopes = toScopeMap(data.get("menuScopes"));
        Map<String, TianquanCompiledScopeVO> actionScopes = toScopeMap(data.get("actionScopes"));
        return new TianquanMeDataScopeVO(
                tenantId,
                tenantCode,
                superAdmin,
                false,
                userId,
                staffId,
                username,
                realName,
                orgId,
                deptId,
                extraDeptIds,
                ancestorOrgIds,
                ancestorDeptIds,
                roleCodes,
                subscribedApps,
                pageCodes,
                actionCodes,
                menuScopes,
                actionScopes
        );
    }

    private static Map<String, TianquanCompiledScopeVO> toScopeMap(JsonNode node) {
        if (node == null || !node.isObject()) {
            return Map.of();
        }
        Map<String, TianquanCompiledScopeVO> out = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> fields = node.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            JsonNode s = entry.getValue();
            if (s != null && s.isObject()) {
                String scope = textOrEmpty(s.get("scope"));
                boolean all = s.path("all").asBoolean(false);
                boolean selfOnly = s.path("selfOnly").asBoolean(false);
                List<Long> orgIds = toLongList(s.get("orgIds"));
                List<Long> deptIds = toLongList(s.get("deptIds"));
                out.put(entry.getKey(), TianquanCompiledScopeVO.of(scope, all, selfOnly, orgIds, deptIds));
            }
        }
        return out;
    }

    private static List<Long> toLongList(JsonNode node) {
        if (node == null || !node.isArray()) {
            return List.of();
        }
        List<Long> out = new ArrayList<>();
        for (JsonNode item : node) {
            Long v = longOrNull(item);
            if (v != null && v > 0L) {
                out.add(v);
            }
        }
        return out;
    }

    private static Set<String> toStringSet(JsonNode node) {
        if (node == null || !node.isArray()) {
            return Set.of();
        }
        Set<String> out = new LinkedHashSet<>();
        for (JsonNode item : node) {
            String s = textOrEmpty(item);
            if (!s.isEmpty()) {
                out.add(s);
            }
        }
        return out;
    }

    private static Long longOrNull(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isNumber()) {
            return node.longValue();
        }
        String text = node.asText("").trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return Long.parseLong(text);
        } catch (NumberFormatException ignored) {
            return null;
        }
    }

    private static String textOrEmpty(JsonNode node) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return "";
        }
        return node.asText("").trim();
    }

    private static String sha256Hex(String raw) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            return String.valueOf(raw.hashCode());
        }
    }
}

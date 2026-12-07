package top.egon.cola.platform.tianquan.jianshen.starter.permission;

import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.util.ClassUtils;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogScope;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncPermission;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncRequest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionDefinition;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.RequiresPermissions;
import top.egon.cola.platform.tianquan.jianshen.starter.autoconfigure.Rbac3StarterProperties;
import top.egon.cola.platform.tianquan.jianshen.starter.security.RBACAPIResource;
import top.egon.cola.platform.tianquan.jianshen.starter.security.RequiresPermission;

import java.io.IOException;
import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * Best-effort startup registrar that scans Spring MVC mappings and beans for permission
 * annotations and posts a deduplicated catalog sync payload to {@code POST /internal/v1/catalog/sync}.
 *
 * <p>Failures are logged at WARN level and never block application startup.</p>
 */
@Slf4j
public class PermissionCatalogAutoRegistrar implements ApplicationRunner {

    static final String SYNC_PATH = "/internal/v1/catalog/sync";

    @FunctionalInterface
    public interface SyncTransport {
        int post(URI uri, String jsonBody, Duration timeout) throws IOException, InterruptedException;
    }

    private final Rbac3StarterProperties properties;
    private final ApplicationContext applicationContext;
    private final List<RequestMappingHandlerMapping> handlerMappings;
    private final ObjectMapper objectMapper;
    private final SyncTransport transport;

    public PermissionCatalogAutoRegistrar(
            Rbac3StarterProperties properties,
            ApplicationContext applicationContext,
            ObjectProvider<RequestMappingHandlerMapping> handlerMappings,
            ObjectMapper objectMapper) {
        this(properties, applicationContext,
                handlerMappings == null ? List.of() : handlerMappings.orderedStream().toList(),
                objectMapper,
                defaultTransport(properties.getCatalogSync().getTimeout()));
    }

    public PermissionCatalogAutoRegistrar(
            Rbac3StarterProperties properties,
            ApplicationContext applicationContext,
            List<RequestMappingHandlerMapping> handlerMappings,
            ObjectMapper objectMapper,
            SyncTransport transport) {
        this.properties = Objects.requireNonNull(properties, "properties");
        this.applicationContext = applicationContext;
        this.handlerMappings = handlerMappings == null ? List.of() : List.copyOf(handlerMappings);
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper");
        this.transport = Objects.requireNonNull(transport, "transport");
    }

    @Override
    public void run(ApplicationArguments args) {
        String appCode = blankToNull(properties.getSystemCode());
        String baseEndpoint = resolveEndpoint();
        try {
            if (appCode == null) {
                log.warn("Skipping startup permission catalog sync: systemCode is not configured");
                return;
            }
            if (baseEndpoint == null) {
                log.warn("Skipping startup permission catalog sync for appCode={}: no sync or authorization endpoint configured", appCode);
                return;
            }
            List<CatalogSyncPermission> permissions = scanPermissions();
            if (permissions.isEmpty()) {
                log.debug("Skipping startup permission catalog sync for appCode={}: no permission annotations found", appCode);
                return;
            }
            URI targetUri = URI.create(buildSyncUrl(baseEndpoint));
            CatalogSyncRequest payload = new CatalogSyncRequest(appCode, resolveTenantId(), permissions);
            String json = objectMapper.writeValueAsString(payload);
            int status = transport.post(targetUri, json, properties.getCatalogSync().getTimeout());
            if (status >= 200 && status < 300) {
                log.info("Startup permission catalog sync completed for appCode={} count={} endpoint={} status={}",
                        appCode, permissions.size(), targetUri, status);
            } else {
                log.warn("Best-effort startup permission catalog sync returned non-2xx for appCode={} endpoint={} status={}",
                        appCode, targetUri, status);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            log.warn("Best-effort startup permission catalog sync interrupted for appCode={} endpoint={}",
                    appCode, baseEndpoint);
        } catch (Exception ex) {
            log.warn("Best-effort startup permission catalog sync failed for appCode={} endpoint={}: {}",
                    appCode, baseEndpoint, ex.getMessage());
        }
    }

    /** Scans configured Spring MVC mappings and application beans and returns deduplicated permissions sorted by code. */
    public List<CatalogSyncPermission> scanPermissions() {
        Map<String, PermissionDefinition> definitions = new LinkedHashMap<>();
        Map<String, CatalogSyncPermission> collected = new TreeMap<>();

        // First pass: collect @PermissionDefinition metadata so @RequiresPermissions can be enriched with meaning/group.
        for (RequestMappingHandlerMapping mapping : handlerMappings) {
            if (mapping == null) {
                continue;
            }
            for (HandlerMethod handlerMethod : mapping.getHandlerMethods().values()) {
                Class<?> beanType = ClassUtils.getUserClass(handlerMethod.getBeanType());
                collectDefinitions(beanType, definitions);
            }
        }
        if (applicationContext != null) {
            for (String beanName : applicationContext.getBeanDefinitionNames()) {
                Class<?> beanType = safeBeanType(beanName);
                if (beanType != null && !isFrameworkClass(beanType)) {
                    collectDefinitions(beanType, definitions);
                }
            }
        }

        // Seed entries from @PermissionDefinition declarations.
        for (PermissionDefinition definition : definitions.values()) {
            String code = blankToNull(definition.code());
            if (code != null) {
                merge(collected, new CatalogSyncPermission(
                        code,
                        blankToNull(definition.meaning()),
                        blankToNull(definition.labelPage()),
                        null,
                        null));
            }
        }

        // Second pass: scan Spring MVC RequestMappingHandlerMappings in deterministic (path, method) order.
        for (RequestMappingHandlerMapping mapping : handlerMappings) {
            if (mapping == null) {
                continue;
            }
            List<Map.Entry<RequestMappingInfo, HandlerMethod>> entries = mapping.getHandlerMethods().entrySet().stream()
                    .sorted(Comparator
                            .comparing((Map.Entry<RequestMappingInfo, HandlerMethod> e) -> Objects.toString(resolvePath(e.getKey()), ""))
                            .thenComparing(e -> Objects.toString(resolveHttpMethod(e.getKey()), ""))
                            .thenComparing(e -> e.getValue().getMethod().getName()))
                    .toList();
            for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : entries) {
                RequestMappingInfo info = entry.getKey();
                HandlerMethod handlerMethod = entry.getValue();
                Class<?> beanType = ClassUtils.getUserClass(handlerMethod.getBeanType());
                Method method = AopUtils.getMostSpecificMethod(handlerMethod.getMethod(), beanType);
                String httpMethod = resolveHttpMethod(info);
                String path = resolvePath(info);
                collectElementPermissions(beanType, method, httpMethod, path, definitions, collected);
            }
        }

        // Third pass: scan Spring beans for class/method annotations outside RequestMappingHandlerMapping.
        if (applicationContext != null) {
            for (String beanName : applicationContext.getBeanDefinitionNames()) {
                Class<?> beanType = safeBeanType(beanName);
                if (beanType == null || isFrameworkClass(beanType)) {
                    continue;
                }
                collectTypeLevelPermissions(beanType, definitions, collected);
                for (Method method : beanType.getDeclaredMethods()) {
                    if (method.isSynthetic() || method.isBridge()) {
                        continue;
                    }
                    collectMethodOnlyPermissions(beanType, method, definitions, collected);
                }
            }
        }

        return List.copyOf(collected.values());
    }

    private void collectDefinitions(Class<?> beanType, Map<String, PermissionDefinition> definitions) {
        if (beanType == null) {
            return;
        }
        for (PermissionDefinition def : AnnotatedElementUtils.findMergedRepeatableAnnotations(beanType, PermissionDefinition.class)) {
            String code = blankToNull(def.code());
            if (code != null) {
                definitions.putIfAbsent(code, def);
            }
        }
        Package pkg = beanType.getPackage();
        if (pkg != null) {
            for (PermissionDefinition def : AnnotatedElementUtils.findMergedRepeatableAnnotations(pkg, PermissionDefinition.class)) {
                String code = blankToNull(def.code());
                if (code != null) {
                    definitions.putIfAbsent(code, def);
                }
            }
        }
    }

    private void collectElementPermissions(
            Class<?> beanType,
            Method method,
            String httpMethod,
            String path,
            Map<String, PermissionDefinition> definitions,
            Map<String, CatalogSyncPermission> collected) {
        PermissionResource methodResource = AnnotatedElementUtils.findMergedAnnotation(method, PermissionResource.class);
        PermissionResource typeResource = AnnotatedElementUtils.findMergedAnnotation(beanType, PermissionResource.class);
        PermissionResource effectiveResource = methodResource != null ? methodResource : typeResource;

        boolean foundPermission = false;
        foundPermission |= collectRequiresPermissions(method, beanType, effectiveResource, httpMethod, path, definitions, collected);
        foundPermission |= collectRequiresPermissions(beanType, beanType, effectiveResource, httpMethod, path, definitions, collected);
        foundPermission |= collectLegacyAnnotations(method, beanType, effectiveResource, httpMethod, path, definitions, collected);
        foundPermission |= collectLegacyAnnotations(beanType, beanType, effectiveResource, httpMethod, path, definitions, collected);

        if (!foundPermission && methodResource != null) {
            String key = blankToNull(methodResource.key());
            if (key != null) {
                merge(collected, new CatalogSyncPermission(
                        key,
                        blankToNull(methodResource.labelKey()),
                        blankToNull(methodResource.labelPage()),
                        httpMethod,
                        path));
            }
        }
    }

    private void collectTypeLevelPermissions(
            Class<?> beanType,
            Map<String, PermissionDefinition> definitions,
            Map<String, CatalogSyncPermission> collected) {
        PermissionResource typeResource = AnnotatedElementUtils.findMergedAnnotation(beanType, PermissionResource.class);
        boolean found = false;
        found |= collectRequiresPermissions(beanType, beanType, typeResource, null, null, definitions, collected);
        found |= collectLegacyAnnotations(beanType, beanType, typeResource, null, null, definitions, collected);
        if (!found && typeResource != null) {
            String key = blankToNull(typeResource.key());
            if (key != null) {
                merge(collected, new CatalogSyncPermission(
                        key,
                        blankToNull(typeResource.labelKey()),
                        blankToNull(typeResource.labelPage()),
                        null,
                        null));
            }
        }
    }

    private void collectMethodOnlyPermissions(
            Class<?> beanType,
            Method method,
            Map<String, PermissionDefinition> definitions,
            Map<String, CatalogSyncPermission> collected) {
        PermissionResource methodResource = AnnotatedElementUtils.findMergedAnnotation(method, PermissionResource.class);
        boolean found = false;
        found |= collectRequiresPermissions(method, beanType, methodResource, null, null, definitions, collected);
        found |= collectLegacyAnnotations(method, beanType, methodResource, null, null, definitions, collected);
        if (!found && methodResource != null) {
            String key = blankToNull(methodResource.key());
            if (key != null) {
                merge(collected, new CatalogSyncPermission(
                        key,
                        blankToNull(methodResource.labelKey()),
                        blankToNull(methodResource.labelPage()),
                        null,
                        null));
            }
        }
    }

    private boolean collectRequiresPermissions(
            AnnotatedElement element,
            Class<?> beanType,
            PermissionResource resource,
            String httpMethod,
            String path,
            Map<String, PermissionDefinition> definitions,
            Map<String, CatalogSyncPermission> collected) {
        Set<RequiresPermissions> annotations = AnnotatedElementUtils.findMergedRepeatableAnnotations(element, RequiresPermissions.class);
        if (annotations.isEmpty()) {
            return false;
        }
        boolean found = false;
        for (RequiresPermissions annotation : annotations) {
            for (String rawCode : annotation.codes()) {
                String code = blankToNull(rawCode);
                if (code == null) {
                    continue;
                }
                found = true;
                PermissionDefinition def = definitions.get(code);
                String name = def != null ? blankToNull(def.meaning())
                        : (resource != null ? blankToNull(resource.labelKey()) : null);
                String group = def != null ? blankToNull(def.labelPage())
                        : (resource != null ? blankToNull(resource.labelPage()) : beanType.getSimpleName());
                merge(collected, new CatalogSyncPermission(code, name, group, httpMethod, path));
            }
        }
        return found;
    }

    private boolean collectLegacyAnnotations(
            AnnotatedElement element,
            Class<?> beanType,
            PermissionResource resource,
            String httpMethod,
            String path,
            Map<String, PermissionDefinition> definitions,
            Map<String, CatalogSyncPermission> collected) {
        boolean found = false;
        RequiresPermission requiresPermission = AnnotatedElementUtils.findMergedAnnotation(element, RequiresPermission.class);
        if (requiresPermission != null) {
            String code = blankToNull(requiresPermission.value());
            if (code != null) {
                found = true;
                PermissionDefinition def = definitions.get(code);
                String name = def != null ? blankToNull(def.meaning())
                        : (resource != null ? blankToNull(resource.labelKey()) : null);
                String group = def != null ? blankToNull(def.labelPage())
                        : (resource != null ? blankToNull(resource.labelPage()) : beanType.getSimpleName());
                merge(collected, new CatalogSyncPermission(code, name, group, httpMethod, path));
            }
        }
        RBACAPIResource apiResource = AnnotatedElementUtils.findMergedAnnotation(element, RBACAPIResource.class);
        if (apiResource != null) {
            String code = blankToNull(apiResource.permission());
            if (code != null) {
                found = true;
                PermissionDefinition def = definitions.get(code);
                String name = def != null ? blankToNull(def.meaning()) : blankToNull(apiResource.name());
                String group = def != null ? blankToNull(def.labelPage()) : beanType.getSimpleName();
                merge(collected, new CatalogSyncPermission(code, name, group, httpMethod, path));
            }
        }
        return found;
    }

    private static void merge(Map<String, CatalogSyncPermission> collected, CatalogSyncPermission candidate) {
        collected.merge(candidate.code(), candidate, (existing, incoming) -> {
            String name = !existing.name().equals(existing.code()) ? existing.name() : incoming.name();
            String group = existing.group() != null ? existing.group() : incoming.group();
            String httpMethod = existing.httpMethod() != null ? existing.httpMethod() : incoming.httpMethod();
            String path = existing.path() != null ? existing.path() : incoming.path();
            return new CatalogSyncPermission(existing.code(), name, group, httpMethod, path);
        });
    }

    private String resolveEndpoint() {
        String configured = blankToNull(properties.getCatalogSync().getEndpoint());
        if (configured != null) {
            return configured;
        }
        return blankToNull(properties.getAuthorization().getEndpoint());
    }

    private String resolveTenantId() {
        String configured = blankToNull(properties.getCatalogSync().getTenantId());
        if (configured != null) {
            return configured;
        }
        List<CatalogScope> scopes = properties.getRuntime().getCatalogScopes();
        if (scopes != null && !scopes.isEmpty() && scopes.getFirst() != null) {
            return blankToNull(scopes.getFirst().tenantId());
        }
        return null;
    }

    private static String buildSyncUrl(String baseEndpoint) {
        String normalized = baseEndpoint.endsWith("/")
                ? baseEndpoint.substring(0, baseEndpoint.length() - 1)
                : baseEndpoint;
        return normalized + SYNC_PATH;
    }

    private static String resolveHttpMethod(RequestMappingInfo info) {
        Set<RequestMethod> methods = info.getMethodsCondition().getMethods();
        if (methods.isEmpty()) {
            return null;
        }
        return methods.stream()
                .map(Enum::name)
                .sorted()
                .findFirst()
                .orElse(null);
    }

    private static String resolvePath(RequestMappingInfo info) {
        Set<String> patterns = info.getPatternValues();
        if (patterns.isEmpty()) {
            return null;
        }
        return patterns.stream()
                .sorted(Comparator.naturalOrder())
                .findFirst()
                .orElse(null);
    }

    private Class<?> safeBeanType(String beanName) {
        try {
            Class<?> type = applicationContext.getType(beanName, false);
            return type == null ? null : ClassUtils.getUserClass(type);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean isFrameworkClass(Class<?> type) {
        String name = type.getName();
        return name.startsWith("java.")
                || name.startsWith("javax.")
                || name.startsWith("jakarta.")
                || name.startsWith("org.springframework.");
    }

    private static String blankToNull(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    static SyncTransport defaultTransport(Duration connectTimeout) {
        Duration bounded = (connectTimeout == null || connectTimeout.isZero() || connectTimeout.isNegative())
                ? Duration.ofSeconds(3)
                : connectTimeout;
        HttpClient client = HttpClient.newBuilder()
                .proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(bounded)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        return (uri, jsonBody, timeout) -> {
            Duration requestTimeout = (timeout == null || timeout.isZero() || timeout.isNegative())
                    ? bounded
                    : timeout;
            HttpRequest.Builder builder = HttpRequest.newBuilder(uri)
                    .timeout(requestTimeout)
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8));
            if ("http".equalsIgnoreCase(uri.getScheme())) {
                builder.version(HttpClient.Version.HTTP_1_1);
            }
            HttpResponse<String> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return response.statusCode();
        };
    }
}

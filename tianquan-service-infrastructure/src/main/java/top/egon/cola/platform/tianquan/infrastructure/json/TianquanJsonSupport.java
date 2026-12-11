package top.egon.cola.platform.tianquan.infrastructure.json;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Component
public class TianquanJsonSupport {

    private final ObjectMapper objectMapper;

    public TianquanJsonSupport(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public String toJson(Object value, String fallback) {
        if (value == null) return fallback;
        try {
            return objectMapper.writeValueAsString(value);
        } catch (Exception ex) {
            throw new IllegalArgumentException("JSON 序列化失败: " + ex.getMessage(), ex);
        }
    }

    public String extractRawJson(Object dbVal, String fallback) {
        if (dbVal == null) return fallback;
        String raw = dbVal instanceof byte[] bytes ? new String(bytes, StandardCharsets.UTF_8) : dbVal.toString();
        if (raw == null || raw.isBlank()) return fallback;
        String trimmed = raw.trim();
        if (trimmed.startsWith("\"") && trimmed.endsWith("\"") && trimmed.length() >= 2) {
            try {
                String unwrapped = objectMapper.readValue(trimmed, String.class);
                if (unwrapped != null && (unwrapped.startsWith("[") || unwrapped.startsWith("{"))) return unwrapped;
            } catch (Exception ignored) {
            }
        }
        return trimmed;
    }

    public List<String> parseStringList(Object dbVal) {
        try {
            List<String> list = objectMapper.readValue(extractRawJson(dbVal, "[]"), new TypeReference<>() {});
            return list == null ? new ArrayList<>() : list;
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    public List<Long> parseLongList(Object dbVal) {
        try {
            List<Long> list = objectMapper.readValue(extractRawJson(dbVal, "[]"), new TypeReference<>() {});
            return list == null ? new ArrayList<>() : list;
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    public List<Map<String, Object>> parseMapList(Object dbVal) {
        try {
            List<Map<String, Object>> list = objectMapper.readValue(extractRawJson(dbVal, "[]"), new TypeReference<>() {});
            return list == null ? new ArrayList<>() : list;
        } catch (Exception ex) {
            return new ArrayList<>();
        }
    }

    public Map<String, Object> parseMap(Object dbVal) {
        try {
            Map<String, Object> map = objectMapper.readValue(extractRawJson(dbVal, "{}"), new TypeReference<>() {});
            return map == null ? new LinkedHashMap<>() : map;
        } catch (Exception ex) {
            return new LinkedHashMap<>();
        }
    }
}

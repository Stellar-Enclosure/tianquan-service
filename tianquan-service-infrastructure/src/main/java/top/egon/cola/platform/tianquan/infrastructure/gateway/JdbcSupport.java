package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcTemplate;
import top.egon.cola.platform.tianquan.common.TianquanBizException;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class JdbcSupport {

    private JdbcSupport() {}

    static long insertReturningId(JdbcTemplate jdbc, String sql, Object... args) {
        Long generated = jdbc.execute((ConnectionCallback<Long>) con -> {
            try (PreparedStatement ps = con.prepareStatement(sql, new String[]{"id"})) {
                for (int i = 0; i < args.length; i++) {
                    ps.setObject(i + 1, args[i]);
                }
                ps.executeUpdate();
                try (ResultSet rs = ps.getGeneratedKeys()) {
                    if (rs != null && rs.next()) {
                        Object val = rs.getObject(1);
                        if (val instanceof Number n) {
                            return n.longValue();
                        }
                        if (val != null) {
                            return Long.parseLong(String.valueOf(val).trim());
                        }
                    }
                }
                return 0L;
            }
        });
        return generated != null ? generated : 0L;
    }

    static boolean matches(Object value, String filter) {
        if (filter == null || filter.isBlank()) return true;
        return str(value).toLowerCase().contains(filter.trim().toLowerCase());
    }

    static boolean matchesExact(Object value, String filter) {
        if (filter == null || filter.isBlank()) return true;
        return str(value).equalsIgnoreCase(filter.trim());
    }

    static String requireText(Map<String, Object> body, String key, String err) {
        String val = str(body.get(key));
        if (val.isBlank()) throw TianquanBizException.badRequest(err);
        return val;
    }

    static String str(Object o) { return o == null ? "" : String.valueOf(o).trim(); }
    static String strOrDefault(Object o, String def) { String s = str(o); return s.isBlank() ? def : s; }

    static Long toLong(Object o) {
        if (o instanceof Number n) return n.longValue();
        if (o instanceof String s && !s.isBlank()) return Long.parseLong(s.trim());
        return null;
    }

    static List<Long> toLongList(Object o) {
        if (!(o instanceof List<?> list)) return List.of();
        List<Long> out = new ArrayList<>();
        for (Object item : list) {
            Long v = toLong(item);
            if (v != null) out.add(v);
        }
        return out;
    }

    static List<String> toStringList(Object o) {
        if (!(o instanceof List<?> list)) return List.of();
        List<String> out = new ArrayList<>();
        for (Object x : list) if (x != null && !String.valueOf(x).isBlank()) out.add(String.valueOf(x).trim());
        return out;
    }

    static String isoUtc(Object o) {
        java.time.Instant inst = toInstantOrNull(o);
        return inst != null ? inst.toString() : null;
    }

    static java.time.Instant toInstantOrNull(Object o) {
        if (o == null) return null;
        if (o instanceof java.sql.Timestamp ts) return ts.toInstant();
        if (o instanceof java.time.Instant inst) return inst;
        if (o instanceof java.time.OffsetDateTime odt) return odt.toInstant();
        if (o instanceof java.time.ZonedDateTime zdt) return zdt.toInstant();
        if (o instanceof java.util.Date d) return d.toInstant();
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) return null;
        String normalized = s.replace(' ', 'T');
        try {
            if (normalized.endsWith("Z")) {
                return java.time.Instant.parse(normalized);
            }
            if (normalized.matches(".*[+-]\\d{2}:?\\d{2}$")) {
                return java.time.OffsetDateTime.parse(normalized).toInstant();
            }
            if (normalized.length() == 10) {
                return java.time.LocalDate.parse(normalized).atStartOfDay(java.time.ZoneOffset.UTC).toInstant();
            }
            return java.time.LocalDateTime.parse(normalized).toInstant(java.time.ZoneOffset.UTC);
        } catch (Exception ex) {
            throw TianquanBizException.badRequest("时间格式无效: " + s);
        }
    }
}

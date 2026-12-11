package top.egon.cola.platform.tianquan.server.unified;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;
import top.egon.cola.platform.tianquan.jianshen.starter.security.Rbac3UserDetails;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.util.List;
import java.util.Map;

/**
 * Resolves the active actor context (tenant, super-admin status, staffId, orgId, username)
 * from Spring Security {@link Authentication} and database directory state.
 */
@Component
public class TianquanRequestContext {

    public record Actor(
            long tenantId,
            String tenantCode,
            boolean superAdmin,
            Long userId,
            Long staffId,
            Long orgId,
            String username
    ) {
        public void requireSuperAdmin() {
            if (!superAdmin) {
                throw new SecurityException("仅平台系统管理员可执行此操作");
            }
        }
    }

    private final JdbcTemplate jdbc;

    public TianquanRequestContext(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Actor resolve(Authentication authentication, HttpServletRequest request) {
        String username = "stellar-tester";
        String requestedTenantCode = request != null ? request.getHeader("X-Tenant-Code") : null;
        String tokenTenant = null;
        boolean authoritySuper = false;

        if (authentication != null) {
            username = authentication.getName();
            Object principal = authentication.getPrincipal();
            if (principal instanceof Rbac3UserDetails details) {
                tokenTenant = details.tenantId();
            } else if (principal instanceof IdentityPrincipal identity) {
                tokenTenant = identity.tenantId();
                if (identity.subject() != null && !identity.subject().isBlank()) {
                    username = identity.subject();
                }
            } else if (principal instanceof Jwt jwt) {
                tokenTenant = jwt.getClaimAsString("tenant_id");
                String preferred = jwt.getClaimAsString("preferred_username");
                if (preferred != null && !preferred.isBlank()) {
                    username = preferred;
                }
            }
            for (GrantedAuthority ga : authentication.getAuthorities()) {
                String a = ga.getAuthority();
                if (a != null && (a.contains("SYSTEM_SUPER_ADMIN") || a.equals("ROLE_SUPER_ADMIN") || a.equals("SCOPE_tianquan:super"))) {
                    authoritySuper = true;
                }
            }
        }

        // Resolve user and primary staff from DB
        List<Map<String, Object>> users = jdbc.queryForList(
                "SELECT id, username FROM tq_user WHERE deleted = FALSE AND username = ?", username);
        Long userId = users.isEmpty() ? null : ((Number) users.getFirst().get("id")).longValue();

        boolean dbSuper = false;
        if (userId != null) {
            Integer cnt = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM tq_staff s JOIN tq_staff_role sr ON sr.staff_id = s.id "
                            + "JOIN tq_role r ON r.id = sr.role_id "
                            + "WHERE s.user_id = ? AND s.deleted = FALSE AND r.deleted = FALSE "
                            + "AND (r.tenant_id = -1 OR r.code = 'SYSTEM_SUPER_ADMIN')",
                    Integer.class, userId);
            dbSuper = cnt != null && cnt > 0;
        }

        boolean isSuper = authoritySuper || dbSuper;

        // Resolve effective tenant
        String effectiveCode = (isSuper && requestedTenantCode != null && !requestedTenantCode.isBlank())
                ? requestedTenantCode.trim()
                : (tokenTenant != null && !tokenTenant.isBlank() ? tokenTenant.trim() : null);

        Map<String, Object> tenantRow = findTenant(effectiveCode, userId);
        long tenantId = tenantRow != null ? ((Number) tenantRow.get("id")).longValue() : 1L;
        String tenantCode = tenantRow != null ? String.valueOf(tenantRow.get("code")) : "control";

        // Super admin operates in control tenant or explicitly selected tenant; if switched to non-control tenant via header, treat as super-session unless header says X-Act-As-Tenant=true
        if (request != null && "true".equalsIgnoreCase(request.getHeader("X-Act-As-Tenant"))) {
            isSuper = false;
        }

        Long staffId = null;
        Long orgId = null;
        if (userId != null) {
            List<Map<String, Object>> staffs = jdbc.queryForList(
                    "SELECT id, org_id FROM tq_staff WHERE deleted = FALSE AND user_id = ? AND tenant_id = ? ORDER BY id LIMIT 1",
                    userId, tenantId);
            if (!staffs.isEmpty()) {
                staffId = ((Number) staffs.getFirst().get("id")).longValue();
                Object o = staffs.getFirst().get("org_id");
                orgId = o instanceof Number n ? n.longValue() : null;
            }
        }

        return new Actor(tenantId, tenantCode, isSuper, userId, staffId, orgId, username);
    }

    private Map<String, Object> findTenant(String codeOrId, Long userId) {
        if (codeOrId != null && !codeOrId.isBlank()) {
            List<Map<String, Object>> byCode = jdbc.queryForList(
                    "SELECT id, code FROM tq_tenant WHERE deleted = FALSE AND code = ?", codeOrId);
            if (!byCode.isEmpty()) {
                return byCode.getFirst();
            }
            if (codeOrId.chars().allMatch(Character::isDigit)) {
                List<Map<String, Object>> byId = jdbc.queryForList(
                        "SELECT id, code FROM tq_tenant WHERE deleted = FALSE AND id = ?", Long.parseLong(codeOrId));
                if (!byId.isEmpty()) {
                    return byId.getFirst();
                }
            }
        }
        if (userId != null) {
            List<Map<String, Object>> byStaff = jdbc.queryForList(
                    "SELECT t.id, t.code FROM tq_tenant t JOIN tq_staff s ON s.tenant_id = t.id "
                            + "WHERE t.deleted = FALSE AND s.deleted = FALSE AND s.user_id = ? ORDER BY s.id LIMIT 1",
                    userId);
            if (!byStaff.isEmpty()) {
                return byStaff.getFirst();
            }
        }
        List<Map<String, Object>> fallback = jdbc.queryForList(
                "SELECT id, code FROM tq_tenant WHERE deleted = FALSE ORDER BY id LIMIT 1");
        return fallback.isEmpty() ? null : fallback.getFirst();
    }
}

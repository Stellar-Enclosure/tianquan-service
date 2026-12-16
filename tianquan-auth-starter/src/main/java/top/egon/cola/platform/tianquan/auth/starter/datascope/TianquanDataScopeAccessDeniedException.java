package top.egon.cola.platform.tianquan.auth.starter.datascope;

import org.springframework.security.access.AccessDeniedException;

/**
 * Thrown when an actor lacks the required Tianquan RBAC3 menu, action, or row-level data scope permission.
 * Extends Spring Security's {@link AccessDeniedException} so web security handlers map it to HTTP 403.
 */
public class TianquanDataScopeAccessDeniedException extends AccessDeniedException {

    private final String code;

    public TianquanDataScopeAccessDeniedException(String code, String message) {
        super(message);
        this.code = code == null || code.isBlank() ? "DATA_SCOPE_FORBIDDEN" : code;
    }

    public String getCode() {
        return code;
    }
}

package top.egon.cola.platform.tianquan.server.unified;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/**
 * Maps domain validation and permission errors in unified Tianquan controllers to clean JSON envelopes.
 */
@RestControllerAdvice(basePackages = "top.egon.cola.platform.tianquan.server.unified")
public class TianquanUnifiedExceptionHandler {

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(TianquanApiResponse.fail(400, ex.getMessage()));
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleConflict(IllegalStateException ex) {
        return ResponseEntity.status(HttpStatus.CONFLICT)
                .body(TianquanApiResponse.fail(409, ex.getMessage()));
    }

    @ExceptionHandler(SecurityException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleForbidden(SecurityException ex) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(TianquanApiResponse.fail(403, ex.getMessage()));
    }
}

package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanBizException;

@RestControllerAdvice
public class TianquanGlobalExceptionHandler {

    @ExceptionHandler(TianquanBizException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleBiz(TianquanBizException ex) {
        return ResponseEntity.status(ex.getStatus())
                .body(TianquanApiResponse.fail(ex.getStatus(), ex.getMessage()));
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleBadRequest(IllegalArgumentException ex) {
        return ResponseEntity.badRequest().body(TianquanApiResponse.fail(400, ex.getMessage()));
    }

    @ExceptionHandler(IllegalStateException.class)
    public ResponseEntity<TianquanApiResponse<Void>> handleConflict(IllegalStateException ex) {
        return ResponseEntity.status(409).body(TianquanApiResponse.fail(409, ex.getMessage()));
    }

    @ExceptionHandler({SecurityException.class, AccessDeniedException.class})
    public ResponseEntity<TianquanApiResponse<Void>> handleForbidden(RuntimeException ex) {
        return ResponseEntity.status(403).body(TianquanApiResponse.fail(403, ex.getMessage()));
    }
}

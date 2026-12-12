package top.egon.cola.platform.tianquan.common;

public class TianquanBizException extends RuntimeException {
    private final int status;

    public TianquanBizException(int status, String message) {
        super(message);
        this.status = status;
    }

    public int getStatus() {
        return status;
    }

    public static TianquanBizException badRequest(String message) {
        return new TianquanBizException(400, message);
    }

    public static TianquanBizException unauthorized(String message) {
        return new TianquanBizException(401, message);
    }

    public static TianquanBizException forbidden(String message) {
        return new TianquanBizException(403, message);
    }

    public static TianquanBizException notFound(String message) {
        return new TianquanBizException(404, message);
    }

    public static TianquanBizException conflict(String message) {
        return new TianquanBizException(409, message);
    }
}

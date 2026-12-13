package top.egon.cola.platform.tianquan.auth.starter;

/**
 * Thrown when a Tianquan JWT fails cryptographic verification, claim validation, or Redis session validation.
 */
public class TianquanJwtVerificationException extends RuntimeException {

    private final String errorCode;

    public TianquanJwtVerificationException(String errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public TianquanJwtVerificationException(String errorCode, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
    }

    public String getErrorCode() {
        return errorCode;
    }
}

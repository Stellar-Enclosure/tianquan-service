package top.egon.cola.platform.tianquan.common;

/**
 * RFC 6749 OAuth 2.0 protocol error carrying HTTP status, {@code error} code, and {@code error_description}.
 */
public class TianquanOAuth2Exception extends RuntimeException {

    private final int httpStatus;
    private final String oauthError;

    public TianquanOAuth2Exception(int httpStatus, String oauthError, String description) {
        super(description);
        this.httpStatus = httpStatus;
        this.oauthError = oauthError;
    }

    public int getHttpStatus() {
        return httpStatus;
    }

    public String getOauthError() {
        return oauthError;
    }
}

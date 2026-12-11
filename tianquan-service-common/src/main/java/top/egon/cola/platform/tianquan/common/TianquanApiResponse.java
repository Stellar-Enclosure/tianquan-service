package top.egon.cola.platform.tianquan.common;

import com.fasterxml.jackson.annotation.JsonInclude;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record TianquanApiResponse<T>(
        boolean success,
        int code,
        String message,
        T data
) {
    public static <T> TianquanApiResponse<T> ok(T data) {
        return new TianquanApiResponse<>(true, 200, "OK", data);
    }

    public static <T> TianquanApiResponse<T> ok(String message, T data) {
        return new TianquanApiResponse<>(true, 200, message, data);
    }

    public static <T> TianquanApiResponse<T> fail(int code, String message) {
        return new TianquanApiResponse<>(false, code, message, null);
    }
}

package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.annotation.JsonValue;

public enum TenantIngressSnapshotStateEnum {
    PREPARED("PREPARED"), SERVING("SERVING"), REVOKED("REVOKED");

    private final String code;

    TenantIngressSnapshotStateEnum(String code) {
        this.code = code;
    }

    @JsonValue
    public String code() {
        return code;
    }
}

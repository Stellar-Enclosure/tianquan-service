package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

public enum TenantIngressErrorEnum {
    MALFORMED(400, "TENANT_INGRESS_MALFORMED"),
    UNTRUSTED(403, "TENANT_INGRESS_UNTRUSTED"),
    NOT_FOUND(404, "TENANT_INGRESS_NOT_FOUND"),
    APP_DISABLED(403, "TENANT_INGRESS_APP_DISABLED"),
    IDENTITY_MISMATCH(403, "TENANT_INGRESS_IDENTITY_MISMATCH"),
    SNAPSHOT_UNAVAILABLE(503, "TENANT_INGRESS_SNAPSHOT_UNAVAILABLE");

    private final int status;
    private final String code;

    TenantIngressErrorEnum(int status, String code) {
        this.status = status;
        this.code = code;
    }

    public int status() {
        return status;
    }

    public String code() {
        return code;
    }
}

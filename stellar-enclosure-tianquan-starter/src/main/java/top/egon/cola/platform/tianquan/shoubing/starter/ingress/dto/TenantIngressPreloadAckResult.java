package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressSnapshotStateEnum;

/** Proof of what the current process has installed from its last fresh authoritative lease batch. */
public record TenantIngressPreloadAckResult(
        @JsonProperty("nonce") String nonce,
        @JsonProperty("receiver") String receiver,
        @JsonProperty("instanceId") String instanceId,
        @JsonProperty("remainingMillis") long remainingMillis,
        @JsonProperty("entries") List<EntryResult> entries) {
    public TenantIngressPreloadAckResult {
        entries = List.copyOf(entries);
    }

    public record EntryResult(
            @JsonProperty("host") String host,
            @JsonProperty("revision") String revision,
            @JsonProperty("digest") String digest,
            @JsonProperty("fence") String fence,
            @JsonProperty("state") TenantIngressSnapshotStateEnum state) { }
}

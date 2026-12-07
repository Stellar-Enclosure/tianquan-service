package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;

/** A publisher challenge for exact local snapshot tuples on one identified Pod. */
public record TenantIngressPreloadAckQueryDTO(
        @JsonProperty("nonce") @NotNull @Pattern(regexp = UUID_PATTERN) String nonce,
        @JsonProperty("podUid") @NotNull @Pattern(regexp = POD_UID_PATTERN) String podUid,
        @JsonProperty("known") @NotNull @Size(max = 1_000)
        List<@NotNull @Valid TenantIngressSnapshotKnownDTO> known) {
    public static final String UUID_PATTERN = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    public static final String POD_UID_PATTERN = "[A-Za-z0-9._-]{1,128}";

    public TenantIngressPreloadAckQueryDTO {
        known = known == null ? null : List.copyOf(known);
    }
}

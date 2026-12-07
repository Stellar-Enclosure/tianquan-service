package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import com.fasterxml.jackson.databind.JsonNode;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressSnapshotStateEnum;

public record TenantIngressSnapshotLeaseEntryDTO(
        @NotBlank @Size(max = 253) String host,
        @NotBlank @Pattern(regexp = "[1-9][0-9]{0,18}") String revision,
        @NotBlank @Pattern(regexp = "[0-9a-f]{64}") String digest,
        @NotBlank @Pattern(regexp = "[1-9][0-9]{0,18}") String fence,
        @NotNull TenantIngressSnapshotStateEnum state,
        JsonNode material) {
    public TenantIngressSnapshotLeaseEntryDTO {
        material = material == null ? null : material.deepCopy();
    }

    @Override
    public JsonNode material() {
        return material == null ? null : material.deepCopy();
    }
}

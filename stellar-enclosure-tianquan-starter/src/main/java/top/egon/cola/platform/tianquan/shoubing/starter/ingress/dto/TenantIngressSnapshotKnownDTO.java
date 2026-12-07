package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record TenantIngressSnapshotKnownDTO(
        @NotBlank @Size(max = 253) String host,
        @NotBlank @Pattern(regexp = "[1-9][0-9]{0,18}") String revision,
        @NotBlank @Pattern(regexp = "[0-9a-f]{64}") String digest,
        @NotBlank @Pattern(regexp = "[1-9][0-9]{0,18}") String fence) {
}

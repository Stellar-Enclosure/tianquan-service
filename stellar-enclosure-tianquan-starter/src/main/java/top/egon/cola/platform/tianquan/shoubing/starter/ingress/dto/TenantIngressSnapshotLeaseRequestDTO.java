package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public record TenantIngressSnapshotLeaseRequestDTO(
        @NotBlank @Pattern(regexp = "[A-Za-z0-9._-]{1,128}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}") String instanceId,
        @NotNull @Size(max = 1000) List<@NotNull @Valid TenantIngressSnapshotKnownDTO> known) {
    public TenantIngressSnapshotLeaseRequestDTO {
        known = known == null ? null : Collections.unmodifiableList(new ArrayList<>(known));
    }
}

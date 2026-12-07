package top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto;

import com.fasterxml.jackson.annotation.JsonFormat;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public record TenantIngressSnapshotLeaseResponseDTO(
        @NotNull @JsonFormat(shape = JsonFormat.Shape.STRING) Instant issuedAt,
        @NotNull @JsonFormat(shape = JsonFormat.Shape.STRING) Instant expiresAt,
        @NotNull @Size(max = 1000) List<@NotNull @Valid TenantIngressSnapshotLeaseEntryDTO> entries) {
    public TenantIngressSnapshotLeaseResponseDTO {
        entries = entries == null ? null : Collections.unmodifiableList(new ArrayList<>(entries));
    }
}

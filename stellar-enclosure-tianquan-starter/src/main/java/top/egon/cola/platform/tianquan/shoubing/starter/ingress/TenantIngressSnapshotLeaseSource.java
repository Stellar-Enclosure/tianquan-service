package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import jakarta.validation.Valid;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseRequestDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.dto.TenantIngressSnapshotLeaseResponseDTO;

/** Authoritative PRIMARY reader or authenticated client for the same lease feed. */
@FunctionalInterface
public interface TenantIngressSnapshotLeaseSource {
    TenantIngressSnapshotLeaseResponseDTO resolve(@Valid TenantIngressSnapshotLeaseRequestDTO request);
}

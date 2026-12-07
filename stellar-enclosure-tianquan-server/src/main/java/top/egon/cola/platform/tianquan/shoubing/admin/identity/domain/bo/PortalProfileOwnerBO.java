package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.bo;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/** Verified identity from a Portal resource bearer. */
public record PortalProfileOwnerBO(
        @NotBlank @Size(max = 64) String subject,
        @NotBlank @Pattern(regexp = "[1-9][0-9]{0,18}") String tenantId
) { }

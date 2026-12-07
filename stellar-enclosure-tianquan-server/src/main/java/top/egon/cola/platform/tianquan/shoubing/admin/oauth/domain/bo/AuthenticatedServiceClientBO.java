package top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import java.time.Duration;

/** Non-secret identity facts from the registration SAS authenticated for this grant. */
public record AuthenticatedServiceClientBO(
        @NotNull @Positive Long clientPk,
        @NotBlank @Size(max = 128) String clientId,
        @NotNull @PositiveOrZero Long credentialVersion,
        @NotNull Duration accessTtl) {
}

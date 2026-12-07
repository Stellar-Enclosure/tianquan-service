package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;
import lombok.experimental.Accessors;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.support.validation.IdentityMobile;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Accessors(chain = true)
@Builder
public class UpdatePortalProfileDTO {
    @NotNull @PositiveOrZero
    private Long expectedVersion;
    @NotBlank @Size(max = 200)
    private String displayName;
    @IdentityMobile @ToString.Exclude
    private String mobile;
    @Email @Size(max = 254) @ToString.Exclude
    private String email;
    @Size(max = 2048) @ToString.Exclude
    private String avatarUrl;
    @Pattern(regexp = "|MALE|FEMALE|UNDISCLOSED")
    private String gender;
}

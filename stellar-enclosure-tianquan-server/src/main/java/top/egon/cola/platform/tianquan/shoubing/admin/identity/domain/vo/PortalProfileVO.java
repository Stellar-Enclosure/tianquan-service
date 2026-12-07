package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo;

import java.time.Instant;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;
import lombok.experimental.Accessors;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.enums.IdentityProfileGenderEnum;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Accessors(chain = true)
@Builder
public class PortalProfileVO {
    private String subject;
    private String username;
    private String tenantId;
    private String displayName;
    @ToString.Exclude private String mobile;
    @ToString.Exclude private String email;
    @ToString.Exclude private String avatarUrl;
    private IdentityProfileGenderEnum gender;
    private Instant lastLoginAt;
    private long version;
}

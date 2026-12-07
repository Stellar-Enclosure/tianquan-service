package top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.po;

import com.baomidou.mybatisplus.annotation.TableName;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;
import lombok.experimental.Accessors;
import lombok.experimental.SuperBuilder;
import top.egon.cola.component.common.mybatis.model.EgonColaModelValidationGroups.Insert;
import top.egon.cola.component.common.mybatis.model.EgonColaModelValidationGroups.Persisted;
import top.egon.cola.component.common.mybatis.model.EgonModel;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Accessors(chain = true)
@SuperBuilder
@EqualsAndHashCode(callSuper = true)
@TableName(value = "oauth_ingress_identity_binding", schema = "tianquan_oauth", autoResultMap = true)
public class TenantIngressIdentityBindingPO extends EgonModel<TenantIngressIdentityBindingPO> {
    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 32, groups = {Insert.class, Persisted.class})
    private String environment;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 32, groups = {Insert.class, Persisted.class})
    private String bindingCode;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 253, groups = {Insert.class, Persisted.class})
    private String host;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 253, groups = {Insert.class, Persisted.class})
    private String authHost;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 36, groups = {Insert.class, Persisted.class})
    private String originChangeId;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 64, groups = {Insert.class, Persisted.class})
    private String initiatingCaller;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Size(max = 6, groups = {Insert.class, Persisted.class})
    private String mode;

    @Size(max = 64, groups = {Insert.class, Persisted.class})
    private String adminSubject;

    @Positive(groups = {Insert.class, Persisted.class})
    private Long identityTenantId;

    @NotNull(groups = {Insert.class, Persisted.class})
    @Positive(groups = {Insert.class, Persisted.class})
    private Long desiredRevision;

    @Size(max = 24576, groups = {Insert.class, Persisted.class})
    private String appFacts;
}

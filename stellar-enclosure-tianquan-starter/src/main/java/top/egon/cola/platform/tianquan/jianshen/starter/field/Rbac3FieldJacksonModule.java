package top.egon.cola.platform.tianquan.jianshen.starter.field;

import com.fasterxml.jackson.databind.module.SimpleModule;
import top.egon.cola.component.common.desensitize.strategy.SensitiveStrategyRegistry;
import top.egon.cola.platform.tianquan.jianshen.starter.permission.PermissionPolicyRegistry;
import top.egon.cola.platform.tianquan.jianshen.starter.security.CurrentRbac3User;

import java.util.Objects;

/** Jackson transport module for Tianquan-Jianshen field decisions. */
public class Rbac3FieldJacksonModule extends SimpleModule {

    public Rbac3FieldJacksonModule(
            CurrentRbac3User currentUser,
            SensitiveStrategyRegistry strategyRegistry) {
        super("Rbac3FieldJacksonModule");
        setSerializerModifier(new Rbac3FieldSerializerModifier(
                currentUser, strategyRegistry));
    }

    public Rbac3FieldJacksonModule(CurrentRbac3User currentUser, SensitiveStrategyRegistry strategyRegistry,
            PermissionPolicyRegistry policies,
            PermissionFieldBindingGuard writes) {
        this(currentUser, strategyRegistry, policies, writes, FieldEnforcementMode.STRICT);
    }

    public Rbac3FieldJacksonModule(CurrentRbac3User currentUser, SensitiveStrategyRegistry strategyRegistry,
            PermissionPolicyRegistry policies, PermissionFieldBindingGuard writes, FieldEnforcementMode mode) {
        super("Rbac3FieldJacksonModule");
        if (Objects.requireNonNull(mode, "mode") != FieldEnforcementMode.OFF) {
            setSerializerModifier(new Rbac3FieldSerializerModifier(currentUser, strategyRegistry, policies, writes, mode));
        }
        if (mode == FieldEnforcementMode.STRICT) {
            setDeserializerModifier(new PermissionFieldDeserializerModifier(policies, writes));
        }
    }
}

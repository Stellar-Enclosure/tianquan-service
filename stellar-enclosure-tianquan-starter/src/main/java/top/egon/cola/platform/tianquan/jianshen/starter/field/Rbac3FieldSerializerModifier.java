package top.egon.cola.platform.tianquan.jianshen.starter.field;

import com.fasterxml.jackson.databind.BeanDescription;
import com.fasterxml.jackson.databind.SerializationConfig;
import com.fasterxml.jackson.databind.ser.BeanPropertyWriter;
import com.fasterxml.jackson.databind.ser.BeanSerializerModifier;
import org.springframework.core.annotation.AnnotatedElementUtils;
import top.egon.cola.component.common.desensitize.annotation.Sensitive;
import top.egon.cola.component.common.desensitize.annotation.SensitiveScene;
import top.egon.cola.component.common.desensitize.metadata.SensitiveMetadataResolver;
import top.egon.cola.component.common.desensitize.strategy.SensitiveStrategyRegistry;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.FieldPermissions;
import top.egon.cola.platform.tianquan.jianshen.starter.permission.PermissionPolicyRegistry;
import top.egon.cola.platform.tianquan.jianshen.starter.security.CurrentRbac3User;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class Rbac3FieldSerializerModifier extends BeanSerializerModifier {

    private final CurrentRbac3User currentUser;
    private final SensitiveStrategyRegistry strategyRegistry;
    private final PermissionPolicyRegistry policies;
    private final PermissionFieldBindingGuard fieldGuard;
    private final FieldEnforcementMode mode;
    private final SensitiveMetadataResolver metadataResolver =
            new SensitiveMetadataResolver();

    Rbac3FieldSerializerModifier(
            CurrentRbac3User currentUser,
            SensitiveStrategyRegistry strategyRegistry) {
        this(currentUser, strategyRegistry, null, null, FieldEnforcementMode.STRICT);
    }

    Rbac3FieldSerializerModifier(CurrentRbac3User currentUser, SensitiveStrategyRegistry strategyRegistry,
            PermissionPolicyRegistry policies, PermissionFieldBindingGuard fieldGuard, FieldEnforcementMode mode) {
        this.currentUser = currentUser;
        this.strategyRegistry = strategyRegistry;
        this.policies = policies;
        this.fieldGuard = fieldGuard;
        this.mode = mode;
    }

    @Override
    public List<BeanPropertyWriter> changeProperties(
            SerializationConfig config,
            BeanDescription beanDesc,
            List<BeanPropertyWriter> beanProperties) {
        List<BeanPropertyWriter> result = new ArrayList<>(beanProperties.size());
        var compiled = policies == null ? Map.<String, PermissionManifest.ResourceDefinition>of()
                : policies.fields(beanDesc.getBeanClass());
        boolean strict = mode == FieldEnforcementMode.STRICT;
        for (BeanPropertyWriter property : beanProperties) {
            var field = compiled.get(property.getName());
            var policy = field == null ? null : field.fieldPolicy();
            if (field != null && (strict || policy != null && (policy.maskedRead() != null || policy.masker() != null))) {
                result.add(new CompiledFieldPropertyWriter(property, field, policies, currentUser, strategyRegistry, fieldGuard));
                continue;
            }
            if (strict ? !compiled.isEmpty() : declaresMasking(property)) {
                throw new IllegalStateException("COMPILED_OUTPUT_FIELD_UNDECLARED");
            }
            RBACFieldResource resource = property.getAnnotation(RBACFieldResource.class);
            if (resource == null) {
                result.add(property);
                continue;
            }
            Sensitive staticSensitive = metadataResolver.resolve(
                    property.getAnnotation(Sensitive.class), SensitiveScene.RESPONSE)
                    .orElse(null);
            result.add(new Rbac3FieldPropertyWriter(property, resource, staticSensitive, currentUser, strategyRegistry));
        }
        return result;
    }

    private static boolean declaresMasking(BeanPropertyWriter property) {
        FieldPermissions rules = property.getAnnotation(FieldPermissions.class);
        if (rules == null && property.getMember() != null) {
            rules = AnnotatedElementUtils.getMergedAnnotation(property.getMember().getAnnotated(), FieldPermissions.class);
        }
        return rules != null && (!rules.masker().isBlank() || rules.maskedRead().codes().length > 0);
    }
}

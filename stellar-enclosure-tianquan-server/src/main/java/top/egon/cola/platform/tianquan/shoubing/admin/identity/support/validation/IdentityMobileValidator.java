package top.egon.cola.platform.tianquan.shoubing.admin.identity.support.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.support.IdentityMobileNormalizer;

public class IdentityMobileValidator implements ConstraintValidator<IdentityMobile, String> {

    @Override
    public boolean isValid(String mobile, ConstraintValidatorContext context) {
        if (mobile == null || mobile.isEmpty()) {
            return true;
        }
        try {
            IdentityMobileNormalizer.e164(mobile);
            return true;
        } catch (IllegalArgumentException failure) {
            return false;
        }
    }
}

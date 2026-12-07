package top.egon.cola.platform.tianquan.shoubing.admin.identity.support;

import com.google.i18n.phonenumbers.NumberParseException;
import com.google.i18n.phonenumbers.PhoneNumberUtil;
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType;

import java.util.regex.Pattern;

public final class IdentityMobileNormalizer {

    private static final String DEFAULT_REGION = "CN";
    private static final PhoneNumberUtil PHONE_NUMBERS = PhoneNumberUtil.getInstance();
    private static final Pattern PHONE_INPUT = Pattern.compile("[+0-9() .-]{1,64}");

    private IdentityMobileNormalizer() {
    }

    public static String e164(String mobile) {
        if (mobile == null || mobile.length() > 64 || !PHONE_INPUT.matcher(mobile.strip()).matches()) {
            throw invalid();
        }
        try {
            var parsed = PHONE_NUMBERS.parse(mobile.strip(), DEFAULT_REGION);
            PhoneNumberType type = PHONE_NUMBERS.getNumberType(parsed);
            if (parsed.hasExtension() || !PHONE_NUMBERS.isValidNumber(parsed)
                    || (type != PhoneNumberType.MOBILE && type != PhoneNumberType.FIXED_LINE_OR_MOBILE)) {
                throw invalid();
            }
            return PHONE_NUMBERS.format(parsed, PhoneNumberUtil.PhoneNumberFormat.E164);
        } catch (NumberParseException failure) {
            throw invalid();
        }
    }

    private static IllegalArgumentException invalid() {
        return new IllegalArgumentException("mobile must be a complete valid mobile number");
    }
}

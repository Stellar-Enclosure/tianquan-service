package top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.command;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.support.IdentityMobileNormalizer;

import java.net.URI;

/** Null leaves a field unchanged and an empty string clears it. */
public record IdentityProfilePatchCommand(
        @Pattern(regexp = "|[+][1-9][0-9]{1,14}") String mobile,
        @Size(max = 254) @Email String email,
        @Size(max = 2048) String avatarUrl,
        @Pattern(regexp = "|MALE|FEMALE|UNDISCLOSED") String gender
) {
    public static IdentityProfilePatchCommand normalized(String mobile, String email, String avatarUrl, String gender) {
        return new IdentityProfilePatchCommand(
                mobile == null || mobile.isEmpty() ? mobile : IdentityMobileNormalizer.e164(mobile),
                email, validatedAvatar(avatarUrl), gender);
    }

    private static String validatedAvatar(String avatarUrl) {
        if (avatarUrl == null || avatarUrl.isEmpty()) {
            return avatarUrl;
        }
        URI uri;
        try {
            uri = URI.create(avatarUrl);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("avatar URL is invalid");
        }
        if (!("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                || uri.getHost() == null || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("avatar URL is invalid");
        }
        return avatarUrl;
    }
}

package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.util.Collections;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Immutable command sent only by the authorized tenant ingress control worker. */
public record AuthorizationProvisionCommandDTO(
        @NotBlank String changeId,
        @NotBlank @Pattern(regexp = "[a-z0-9][a-z0-9-]{1,30}[a-z0-9]") String bindingCode,
        @NotBlank String desiredRevision,
        @NotBlank @Pattern(regexp = "[0-9a-f]{64}") String requestDigest,
        @NotBlank @Pattern(regexp = "[a-z][a-z0-9-]{0,31}") String environment,
        @NotBlank String identityTenantId,
        @NotBlank @Pattern(regexp = "create|adopt") String mode,
        @Pattern(regexp = "[A-Za-z0-9._:@-]{1,64}") String adminSubject,
        @NotNull @Size(min = 1, max = 4) List<@NotBlank String> applications,
        @JsonInclude(JsonInclude.Include.NON_NULL) Integer policyProfileVersion,
        @JsonInclude(JsonInclude.Include.NON_NULL) @Pattern(regexp = "[0-9a-f]{64}") String policyProfileDigest
) {
    public static final String CREATE = "create";
    public static final int POLICY_PROFILE_VERSION = 2;
    private static final Set<String> APPS = Set.of("portal", "tianquan-jianshen", "yuheng", "tianshu");
    private static final java.util.regex.Pattern LONG_ID = java.util.regex.Pattern.compile("[1-9][0-9]{0,18}");
    private static final java.util.regex.Pattern UUID_ID = java.util.regex.Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    public AuthorizationProvisionCommandDTO {
        applications = applications == null ? null : Collections.unmodifiableList(new ArrayList<>(applications));
    }

    public AuthorizationProvisionCommandDTO(String changeId, String bindingCode, String desiredRevision,
            String requestDigest, String environment, String identityTenantId, String mode, String adminSubject,
            List<String> applications) {
        this(changeId, bindingCode, desiredRevision, requestDigest, environment, identityTenantId, mode, adminSubject,
                applications, null, null);
    }

    @JsonIgnore
    @AssertTrue(message = "Invalid operation identifiers")
    public boolean isOperationValid() {
        return isCanonicalChangeId(changeId) && isCanonicalPositiveLong(desiredRevision) && isCanonicalPositiveLong(identityTenantId);
    }

    @JsonIgnore
    @AssertTrue(message = "Invalid ingress authorization profile")
    public boolean isProfileValid() {
        return bindingCode != null && !bindingCode.startsWith("auth-")
                && applications != null && applications.contains("portal")
                && applications.stream().allMatch(AuthorizationProvisionCommandDTO::supportedApplication)
                && new HashSet<>(applications).size() == applications.size()
                && (CREATE.equals(mode) ? adminSubject != null : adminSubject == null)
                && (policyProfileVersion == null && policyProfileDigest == null
                    || versionedPolicy() && policyProfileDigest != null && applications.size() == APPS.size());
    }

    public boolean versionedPolicy() {
        return Integer.valueOf(POLICY_PROFILE_VERSION).equals(policyProfileVersion);
    }

    public List<String> sortedApplications() {
        return applications.stream().sorted().toList();
    }

    public static boolean supportedApplication(String application) {
        return application != null && APPS.contains(application);
    }

    public static boolean isCanonicalChangeId(String value) {
        return value != null && (isCanonicalPositiveLong(value) || UUID_ID.matcher(value).matches());
    }

    public static boolean isCanonicalPositiveLong(String value) {
        return value != null && LONG_ID.matcher(value).matches()
                && (value.length() < 19 || value.compareTo(Long.toString(Long.MAX_VALUE)) <= 0);
    }
}

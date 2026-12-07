package top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import com.fasterxml.jackson.annotation.JsonValue;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Set;
import org.hibernate.validator.constraints.CodePointLength;

/** Wire input shared by read-only validation and owner execution. */
@JsonPropertyOrder(alphabetic = true)
public record TenantIngressIdentityProvisionDTO(
        @NotNull @Pattern(regexp = CHANGE_ID) String changeId,
        @Pattern(regexp = CHANGE_ID) String originChangeId,
        @NotNull @Pattern(regexp = CODE) String bindingCode,
        @NotNull @Pattern(regexp = POSITIVE_LONG) String desiredRevision,
        @NotNull @Pattern(regexp = DIGEST) String requestDigest,
        @NotNull @Pattern(regexp = ENVIRONMENT) String environment,
        @NotNull ModeEnum mode,
        @NotBlank @CodePointLength(max = 200) String name,
        @NotNull @Size(max = 253) @Pattern(regexp = DNS_HOST) String host,
        @NotNull @Size(max = 253) @Pattern(regexp = DNS_HOST) String authHost,
        @Pattern(regexp = SUBJECT) String initialAdminSubject,
        @Pattern(regexp = POSITIVE_LONG) String identityTenantId,
        @NotNull @Size(min = 1, max = 4) List<@NotNull @Pattern(regexp = APP) String> applications,
        StepEnum step) {
    public static final String BASE_PATH = "/internal/v1/tenant-ingress/identity-provisions";
    public static final String VALIDATE_PATH = BASE_PATH + ":validate";
    public static final String EXECUTE_PATH = BASE_PATH + ":execute";
    public static final String VERIFY_PATH = BASE_PATH + ":verify";
    public static final String PROVISION_SCOPE = "service:tenant-ingress:identity-provision";
    public static final String VERIFY_SCOPE = "service:tenant-ingress:identity-verify";
    public static final String CODE = "(?=.{3,32}$)(?!auth-)[a-z][a-z0-9]*(?:-[a-z0-9]+)*";
    public static final String POSITIVE_LONG = "[1-9][0-9]{0,18}";
    public static final String CHANGE_ID = POSITIVE_LONG + "|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    public static final String DIGEST = "[0-9a-f]{64}";
    public static final String ENVIRONMENT = "[a-z][a-z0-9-]{0,31}";
    public static final String SUBJECT = "[A-Za-z0-9._:@-]{1,64}";
    public static final String APP = "portal|tianquan-jianshen|yuheng|tianshu";
    public static final String DNS_HOST = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+";
    public static final Set<String> APPS = Set.of("portal", "tianquan-jianshen", "yuheng", "tianshu");

    public TenantIngressIdentityProvisionDTO {
        originChangeId = originChangeId == null ? changeId : originChangeId;
        if (applications != null) applications = List.copyOf(applications);
    }

    public TenantIngressIdentityProvisionDTO withoutStep() {
        return new TenantIngressIdentityProvisionDTO(changeId, originChangeId, bindingCode, desiredRevision, requestDigest,
                environment, mode, name, host, authHost, initialAdminSubject, identityTenantId, applications, null);
    }

    public record VerifyQuery(
            @NotNull @Pattern(regexp = CHANGE_ID) String changeId,
            @NotNull @Pattern(regexp = CODE) String bindingCode,
            @NotNull @Pattern(regexp = POSITIVE_LONG) String desiredRevision,
            @NotNull @Pattern(regexp = DIGEST) String requestDigest,
            @NotNull @Pattern(regexp = ENVIRONMENT) String environment,
            @NotNull @Pattern(regexp = POSITIVE_LONG) String identityTenantId,
            @NotNull @Size(min = 1, max = 4) List<@NotNull @Pattern(regexp = APP) String> applications) {

        public VerifyQuery {
            if (applications != null) applications = applications.stream().sorted().toList();
        }

        @JsonIgnore
        @AssertTrue(message = "Expected a distinct application set containing portal")
        public boolean isApplicationSetValid() {
            return applications != null && applications.contains("portal")
                    && applications.stream().distinct().count() == applications.size();
        }
    }

    public enum ModeEnum {
        CREATE("create"), ADOPT("adopt");

        private final String code;

        ModeEnum(String code) {
            this.code = code;
        }

        @JsonValue
        public String code() { return code; }

        @JsonCreator
        public static ModeEnum fromCode(String code) {
            return switch (code) {
                case "create" -> CREATE;
                case "adopt" -> ADOPT;
                default -> throw new IllegalArgumentException("TENANT_INGRESS_MODE_INVALID");
            };
        }
    }

    public enum StepEnum {
        IDENTITY("IDENTITY"), CLIENTS("CLIENTS");

        private final String code;

        StepEnum(String code) {
            this.code = code;
        }

        @JsonValue
        public String code() { return code; }
    }

    public enum OutcomeEnum {
        VALIDATED("VALIDATED"), COMPLETED("COMPLETED"), VERIFIED("VERIFIED");

        private final String code;

        OutcomeEnum(String code) {
            this.code = code;
        }

        @JsonValue
        public String code() { return code; }
    }

    @JsonInclude(JsonInclude.Include.ALWAYS)
    public record ReceiptResult(
            OutcomeEnum outcome, StepEnum step, String changeId, String originChangeId, String bindingCode,
            String desiredRevision, String requestDigest, String environment, ModeEnum mode,
            String identityTenantId, String identityTenantCode, String adminSubject, String tenantState,
            String identityState, String membershipState, String issuer, List<ApplicationResult> applications) {
        public ReceiptResult {
            applications = List.copyOf(applications);
        }
    }

    @JsonInclude(JsonInclude.Include.ALWAYS)
    public record ApplicationResult(
            String app, String registrationId, String clientId, String resource, String redirectUri,
            String popupRedirectUri, String embeddedPopupRedirectUri, List<String> scopes) {
        public ApplicationResult {
            scopes = List.copyOf(scopes);
        }
    }
}

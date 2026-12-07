package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;
import java.util.Objects;

/** Original committed result. Later retries return the same serialized facts. */
public record AuthorizationProvisionReceiptVO(
        String outcome, String step, String changeId, String bindingCode, String desiredRevision,
        String requestDigest, String environment, String identityTenantId, List<String> applications,
        @JsonInclude(JsonInclude.Include.NON_NULL) Integer policyProfileVersion,
        @JsonInclude(JsonInclude.Include.NON_NULL) String policyProfileDigest,
        @JsonInclude(JsonInclude.Include.NON_NULL) List<ApplicationResultVO> applicationResults
) {
    public static final String STEP = "AUTHORIZATION";
    public static final String PROVISIONED = "PROVISIONED";
    public static final String PRESERVED = "PRESERVED";
    public static final String SKIP_DEFAULT_ROLE = "SKIP_DEFAULT_ROLE";
    public static final String INITIALIZED = "INITIALIZED";
    public static final String ALREADY_INITIALIZED = "ALREADY_INITIALIZED";

    public AuthorizationProvisionReceiptVO {
        applications = List.copyOf(applications);
        applicationResults = applicationResults == null ? null : List.copyOf(applicationResults);
    }

    public static AuthorizationProvisionReceiptVO completed(AuthorizationProvisionCommandDTO command, boolean initialized) {
        return completed(command, initialized, null);
    }

    public static AuthorizationProvisionReceiptVO completed(AuthorizationProvisionCommandDTO command, boolean initialized,
            List<ApplicationResultVO> applicationResults) {
        return new AuthorizationProvisionReceiptVO(initialized ? PROVISIONED : PRESERVED, STEP, command.changeId(),
                command.bindingCode(), command.desiredRevision(), command.requestDigest(), command.environment(),
                command.identityTenantId(), command.sortedApplications(), command.policyProfileVersion(),
                command.policyProfileDigest(), applicationResults);
    }

    public boolean matches(AuthorizationProvisionCommandDTO command) {
        if (!(PRESERVED.equals(outcome) || AuthorizationProvisionCommandDTO.CREATE.equals(command.mode())
                    && PROVISIONED.equals(outcome))
                || !equals(completed(command, PROVISIONED.equals(outcome), applicationResults))) {
            return false;
        }
        if (!command.versionedPolicy()) {
            return applicationResults == null;
        }
        if (applicationResults == null || !applications.equals(applicationResults.stream()
                .map(ApplicationResultVO::application).toList())) {
            return false;
        }
        if (!AuthorizationProvisionCommandDTO.CREATE.equals(command.mode())) {
            return applicationResults.stream().allMatch(item -> PRESERVED.equals(item.decision()));
        }
        return applicationResults.stream().noneMatch(item -> PRESERVED.equals(item.decision()))
                && PROVISIONED.equals(outcome) == applicationResults.stream()
                        .anyMatch(item -> INITIALIZED.equals(item.decision()));
    }

    public record ApplicationResultVO(String application, String decision) {

        public ApplicationResultVO {
            if (!AuthorizationProvisionCommandDTO.supportedApplication(application) || decision == null
                    || switch (decision) {
                        case INITIALIZED, ALREADY_INITIALIZED, PRESERVED -> false;
                        case SKIP_DEFAULT_ROLE -> !AuthorizationProvisionProperties.supportsSkipDefaultRole(application);
                        default -> true;
                    }) {
                throw new IllegalArgumentException("Invalid tenant ingress application authorization result");
            }
        }
    }
}

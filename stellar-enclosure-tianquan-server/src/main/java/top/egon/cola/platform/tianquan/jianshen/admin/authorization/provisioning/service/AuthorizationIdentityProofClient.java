package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.service;

import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.server.ResponseStatusException;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionProperties.AuthorityBindingVO;
import top.egon.cola.platform.tianquan.jianshen.admin.registration.catalog.domain.convertor.PermissionCatalogJson;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceOAuth2Client;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceTokenRequest;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Set;

@Slf4j
@Component("authorizationIdentityProofClient")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class AuthorizationIdentityProofClient {

    private static final String VERIFY_PATH = "/internal/v1/tenant-ingress/identity-provisions:verify";
    private static final String VERIFY_SCOPE = "service:tenant-ingress:identity-verify";
    private static final int MAX_RECEIPT_BYTES = 8192;
    private static final Duration TOKEN_TIMEOUT = Duration.ofSeconds(3);

    @Qualifier("idpServiceOAuth2Client")
    private final ObjectProvider<IdpServiceOAuth2Client> oauth;
    private final PermissionCatalogJson json;
    @Qualifier("authorizationIdentityProofRestClient")
    private final RestClient http;

    public IdentityProofVO verify(AuthorizationProvisionCommandDTO command, AuthorityBindingVO binding) {
        var request = new VerifyCommandDTO(command.changeId(), command.bindingCode(), command.desiredRevision(),
                command.requestDigest(), command.environment(), command.identityTenantId(), command.sortedApplications());
        var tokenRequest = new IdpServiceTokenRequest(binding.registrationId(), binding.appId(),
                binding.resourceUri(), binding.context(), binding.tenantId(), Set.of(VERIFY_SCOPE));
        var client = oauth.getIfAvailable();
        if (client == null) throw unavailable();

        String bearer;
        try {
            bearer = client.authorizeBounded(tokenRequest, binding.tokenIssuer().toString(), TOKEN_TIMEOUT).getTokenValue();
        } catch (RuntimeException error) {
            log.warn("Tenant ingress identity proof credential unavailable for environment {}", command.environment());
            throw unavailable();
        }

        VerifyReceiptVO receipt;
        try {
            receipt = http.post().uri(binding.origin().resolve(VERIFY_PATH))
                    .headers(headers -> headers.setBearerAuth(bearer))
                    .contentType(MediaType.APPLICATION_JSON).accept(MediaType.APPLICATION_JSON).body(json.write(request))
                    .exchange((outgoing, incoming) -> {
                        int status = incoming.getStatusCode().value();
                        if (status == 404 || status == 409) {
                            throw new ResponseStatusException(HttpStatus.CONFLICT, "IDENTITY_PROOF_NOT_READY");
                        }
                        if (status != 200 || !MediaType.APPLICATION_JSON.isCompatibleWith(incoming.getHeaders().getContentType())) {
                            throw unavailable();
                        }
                        byte[] bytes = incoming.getBody().readNBytes(MAX_RECEIPT_BYTES + 1);
                        if (bytes.length > MAX_RECEIPT_BYTES) throw unavailable();
                        return json.read(new String(bytes, StandardCharsets.UTF_8), VerifyReceiptVO.class);
                    });
        } catch (RestClientException | IllegalArgumentException invalid) {
            log.warn("Tenant ingress identity proof transport or receipt unavailable for environment {}", command.environment());
            throw unavailable();
        }
        if (receipt == null || !receipt.matches(request, command)) {
            log.warn("Tenant ingress identity proof differs from the requested operation {}", command.changeId());
            throw new ResponseStatusException(HttpStatus.CONFLICT, "IDENTITY_PROOF_MISMATCH");
        }
        return new IdentityProofVO(receipt.originChangeId(), receipt.adminSubject());
    }

    private static ResponseStatusException unavailable() {
        return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "IDENTITY_PROOF_UNAVAILABLE");
    }

    public record IdentityProofVO(String originChangeId, String adminSubject) { }

    private record VerifyCommandDTO(String changeId, String bindingCode, String desiredRevision,
                                    String requestDigest, String environment, String identityTenantId, List<String> applications) {
        private boolean matchesIdentity(VerifyReceiptVO receipt) {
            return Objects.equals(changeId, receipt.changeId()) && Objects.equals(bindingCode, receipt.bindingCode())
                    && Objects.equals(desiredRevision, receipt.desiredRevision()) && Objects.equals(requestDigest, receipt.requestDigest())
                    && Objects.equals(environment, receipt.environment()) && Objects.equals(identityTenantId, receipt.identityTenantId());
        }
    }

    private record VerifyReceiptVO(String outcome, String step, String changeId, String bindingCode,
                                   String desiredRevision, String requestDigest, String environment,
                                   String identityTenantId, String originChangeId, String mode, String identityTenantCode,
                                   String tenantState,
                                   @JsonProperty(value = "identityState", required = true) String identityState,
                                   @JsonProperty(value = "membershipState", required = true) String membershipState,
                                   @JsonProperty(value = "adminSubject", required = true) String adminSubject,
                                   @JsonProperty(value = "issuer", required = true) String issuer, List<String> applications) {

        private VerifyReceiptVO {
            applications = applications == null ? null : List.copyOf(applications);
        }

        private boolean matches(VerifyCommandDTO request, AuthorizationProvisionCommandDTO command) {
            if (!"VERIFIED".equals(outcome) || !"IDENTITY".equals(step)
                    || !request.matchesIdentity(this) || !"ACTIVE".equals(tenantState)
                    || !command.mode().equals(mode) || identityTenantCode == null || identityTenantCode.isBlank()
                    || issuer != null || applications == null || !applications.isEmpty()) {
                return false;
            }
            if (AuthorizationProvisionCommandDTO.CREATE.equals(mode)) {
                return AuthorizationProvisionCommandDTO.isCanonicalChangeId(originChangeId)
                        && command.bindingCode().equals(identityTenantCode) && command.adminSubject().equals(adminSubject)
                        && "ACTIVE".equals(identityState) && "ACTIVE".equals(membershipState);
            }
            return adminSubject == null && identityState == null && membershipState == null
                    && AuthorizationProvisionCommandDTO.isCanonicalChangeId(originChangeId);
        }
    }
}

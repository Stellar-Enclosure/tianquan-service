package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;
import java.time.Clock;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressProperties.PublisherBindingDTO;
import top.egon.cola.platform.tianquan.shoubing.starter.security.AccessTokenVerification;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.ServiceAccessTokenVerifier;

/** Authentication and exact credential binding for the two publisher control permissions. */
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
final class TenantIngressControlAuthentication {
    static final String ACK_SCOPE = "service:tenant-ingress:ack";
    static final String PROBE_SCOPE = "service:tenant-ingress:probe";
    private static final int MAX_TOKEN_LENGTH = 8_192;
    private static final int MAX_PROBE_NONCES = 4_096;
    private static final long NONCE_RETENTION_NANOS = TenantIngressProbeGrantVO.MAX_LIFETIME.toNanos();
    private static final Pattern COMPACT_JWT = Pattern.compile("[A-Za-z0-9_-]+(?:[.][A-Za-z0-9_-]+){2}");
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z0-9:._@-]{1,128}");

    private final ServiceAccessTokenVerifier verifier;
    private final IdpObservedVerificationComponent observations;
    private final BindingVO binding;
    private final Clock clock;
    private final LongSupplier nanoTime;
    private final Map<String, Long> usedProbeNonces = new HashMap<>();

    static TenantIngressControlAuthentication create(ServiceAccessTokenVerifier verifier,
            IdpObservedVerificationComponent observations, PublisherBindingDTO binding, URI resource, Clock clock) {
        return create(verifier, observations, binding, resource, clock, System::nanoTime);
    }

    static TenantIngressControlAuthentication create(ServiceAccessTokenVerifier verifier,
            IdpObservedVerificationComponent observations, PublisherBindingDTO binding, URI resource, Clock clock,
            LongSupplier nanoTime) {
        return new TenantIngressControlAuthentication(verifier, observations, BindingVO.from(binding, resource), clock, nanoTime);
    }

    OutcomeEnum authenticate(List<String> authorization, String scope) {
        try {
            return authenticateBound(authorization, scope);
        } catch (RuntimeException unavailable) {
            log.debug("Tenant ingress control credential verification unavailable: {}",
                    unavailable.getClass().getSimpleName());
            return OutcomeEnum.UNAVAILABLE;
        }
    }

    private OutcomeEnum authenticateBound(List<String> authorization, String scope) {
        String token = bearer(authorization);
        if (token == null) {
            return observations.authenticationFailure() ? OutcomeEnum.UNAUTHENTICATED : OutcomeEnum.UNAVAILABLE;
        }
        var verification = verifier.verify(token);
        if (verification instanceof AccessTokenVerification.Valid<ServiceIdentityPrincipal> valid) {
            var proof = valid.proof();
            if (proof == null || proof.subjectRef() == null || proof.clientRef() == null || proof.tokenRef() == null
                    || valid.verifiedIssuer() == null) {
                return OutcomeEnum.UNAVAILABLE;
            }
            if (binding.permits(valid, scope)) {
                return OutcomeEnum.AUTHORIZED;
            }
            return observations.authorizationDenied(proof) ? OutcomeEnum.FORBIDDEN : OutcomeEnum.UNAVAILABLE;
        }
        return verification instanceof AccessTokenVerification.Unavailable<?> ? OutcomeEnum.UNAVAILABLE
                : OutcomeEnum.UNAUTHENTICATED;
    }

    Clock clock() {
        return clock;
    }

    synchronized boolean useProbeNonce(TenantIngressProbeGrantVO probe) {
        if (!probe.freshAt(clock.instant())) {
            return false;
        }
        long now = nanoTime.getAsLong();
        usedProbeNonces.values().removeIf(acceptedAt -> now - acceptedAt >= NONCE_RETENTION_NANOS);
        if (usedProbeNonces.size() >= MAX_PROBE_NONCES || usedProbeNonces.containsKey(probe.nonce())) {
            return false;
        }
        usedProbeNonces.put(probe.nonce(), now);
        return true;
    }

    private static String bearer(List<String> headers) {
        if (headers == null || headers.size() != 1) {
            return null;
        }
        String header = headers.getFirst();
        String prefix = "Bearer ";
        if (header.length() > prefix.length() + MAX_TOKEN_LENGTH || !header.regionMatches(true, 0, prefix, 0, prefix.length())) {
            return null;
        }
        String token = header.substring(prefix.length());
        return COMPACT_JWT.matcher(token).matches() ? token : null;
    }

    enum OutcomeEnum {
        AUTHORIZED(200), UNAUTHENTICATED(401), FORBIDDEN(403), UNAVAILABLE(503);
        private final int status;

        OutcomeEnum(int status) {
            this.status = status;
        }

        int status() {
            return status;
        }
    }

    record BindingVO(ServiceTokenContext context, String issuer, String resource, String clientId, String appId,
            String sourceBizCode, String sourceAppCode, String environment, String controlTenantId) {
        private static BindingVO from(PublisherBindingDTO config, URI resource) {
            ServiceTokenContext context = Objects.requireNonNull(config.getContext(),
                    "Tenant ingress control publisher context is required");
            String tenantId = config.getControlTenantId();
            if (context == ServiceTokenContext.TENANT) {
                TenantIngressFormats.positiveLong(tenantId);
            } else if (tenantId != null && !tenantId.isEmpty()) {
                throw new IllegalArgumentException("Tenant ingress platform publisher cannot bind a control tenant");
            }
            URI issuerUri = TenantIngressMaterialCodec.https(config.getIssuer().toASCIIString());
            if (TenantIngressFormats.humanIssuer(issuerUri)) {
                throw new IllegalArgumentException("Tenant ingress control requires a SERVICE issuer");
            }
            return new BindingVO(context, issuerUri.toASCIIString(),
                    TenantIngressMaterialCodec.https(resource.toASCIIString()).toASCIIString(),
                    required(config.getClientId()), required(config.getAppId()), required(config.getSourceBizCode()),
                    required(config.getSourceAppCode()), required(config.getEnvironment()),
                    context == ServiceTokenContext.TENANT ? tenantId : null);
        }

        private boolean permits(AccessTokenVerification.Valid<ServiceIdentityPrincipal> valid, String scope) {
            var principal = valid.principal();
            var proof = valid.proof();
            return issuer.equals(valid.verifiedIssuer().toASCIIString()) && issuer.equals(proof.issuer().toASCIIString())
                    && resource.equals(principal.resourceUri().toASCIIString())
                    && resource.equals(proof.resource().toASCIIString()) && principal.resourceVersion() > 0
                    && context == principal.scopeContext() && Objects.equals(controlTenantId, principal.tenantId())
                    && clientId.equals(principal.clientId()) && appId.equals(principal.appId())
                    && sourceBizCode.equals(principal.sourceBizCode()) && sourceAppCode.equals(principal.sourceAppCode())
                    && environment.equals(principal.sourceEnvironment())
                    && principal.scopes().contains(scope) && valid.scopes().contains(scope);
        }

        private static String required(String identifier) {
            if (identifier == null || !IDENTIFIER.matcher(identifier).matches()) {
                throw new IllegalArgumentException("Tenant ingress control publisher binding is invalid");
            }
            return identifier;
        }
    }
}

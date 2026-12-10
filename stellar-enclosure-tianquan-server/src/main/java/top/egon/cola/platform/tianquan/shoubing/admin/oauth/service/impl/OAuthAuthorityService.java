package top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl;

import java.net.URI;
import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import top.egon.cola.component.common.crypto.digest.Digests;
import top.egon.cola.platform.tianquan.shoubing.admin.audit.service.impl.OAuthAuditDeliveryService;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.bo.PortalProfileOwnerBO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repository.IdentityUserRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthPortalProperties;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthAuthenticationBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthAuthorizationBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthClientBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.OAuthClientPurposeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.RealmTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthAuthenticationRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthAuthorizationRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthClientRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.permission.PortalProfilePermissionMetadata;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityTokenVerifier.VerifiedAccess;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.domain.bo.OAuthResourceBO;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.repository.OAuthGrantRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.repository.OAuthResourceRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.enums.OAuthSecurityTargetEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.enums.OAuthTokenTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.token.domain.bo.OAuthTokenBO;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthRevocationRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSecurityStateRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthTokenRepository;
import top.egon.cola.platform.tianquan.shoubing.contract.OAuthSecurityVersionBO;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuditReceipt;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuthorityScopes;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateRequest;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentitySecurityStateResponse;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityStatePurpose;
import top.egon.cola.platform.tianquan.shoubing.core.audit.TokenUsageAuditEvent;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUserStatus;
import top.egon.cola.platform.tianquan.shoubing.core.oauth.OAuthClient;
import top.egon.cola.platform.tianquan.shoubing.core.port.TenantMembershipPort;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ClientResourceGrant;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ResourceGrantType;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ResourceServerStatus;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressPrincipalGuard;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;

/** Terminates identity-state and audit requests at the PostgreSQL owner without remote recursion. */
@Service("oauthAuthorityService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Slf4j
public class OAuthAuthorityService {

    @Qualifier("oauthAuthorityTokenVerifier") private final OAuthAuthorityTokenVerifier verifier;
    @Qualifier("oAuthAuthorizationRepository") private final OAuthAuthorizationRepository authorizations;
    @Qualifier("oAuthClientRepository") private final OAuthClientRepository clients;
    @Qualifier("oAuthTokenRepository") private final OAuthTokenRepository tokens;
    @Qualifier("oAuthAuthenticationRepository") private final OAuthAuthenticationRepository authentications;
    @Qualifier("oAuthSecurityStateRepository") private final OAuthSecurityStateRepository securityStates;
    @Qualifier("oAuthRevocationRepository") private final OAuthRevocationRepository revocations;
    @Qualifier("oAuthResourceRepository") private final OAuthResourceRepository resources;
    @Qualifier("oAuthGrantRepository") private final OAuthGrantRepository grants;
    @Qualifier("identityUserRepository") private final IdentityUserRepository users;
    @Qualifier("tenantMembershipPort") private final TenantMembershipPort memberships;
    @Qualifier("oauthManagementRealmResolver") private final OAuthManagementRealmResolver managementRealms;
    @Qualifier("oauthAuditDeliveryService") private final OAuthAuditDeliveryService auditDelivery;
    @Qualifier("idpStarterProperties") private final IdpStarterProperties properties;
    @Qualifier("idpClock") private final Clock clock;
    @Qualifier(OAuthForeignUserAuthorityProperties.BEAN_NAME) private final OAuthForeignUserAuthorityProperties foreignUserAuthority;
    private volatile OAuthExecutionPrimaryGuard executionPrimary;

    /** Direct legacy construction remains owner-only; Spring injects the explicit policy through the full constructor. */
    public OAuthAuthorityService(OAuthAuthorityTokenVerifier verifier, OAuthAuthorizationRepository authorizations,
            OAuthClientRepository clients, OAuthTokenRepository tokens, OAuthAuthenticationRepository authentications,
            OAuthSecurityStateRepository securityStates, OAuthRevocationRepository revocations, OAuthResourceRepository resources,
            OAuthGrantRepository grants, IdentityUserRepository users, TenantMembershipPort memberships,
            OAuthManagementRealmResolver managementRealms, OAuthAuditDeliveryService auditDelivery,
            IdpStarterProperties properties, Clock clock) {
        this(verifier, authorizations, clients, tokens, authentications, securityStates, revocations, resources, grants,
                users, memberships, managementRealms, auditDelivery, properties, clock,
                new OAuthForeignUserAuthorityProperties(List.of()));
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    void setExecutionPrimary(@Qualifier("oauthExecutionPrimaryGuard") OAuthExecutionPrimaryGuard guard) {
        this.executionPrimary = Objects.requireNonNull(guard, "guard");
    }

    /** Local Portal self-service accepts only the configured Portal USER resource. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public PortalProfileOwnerBO authenticatePortal(String compact, OAuthPortalProperties portals) {
        return authenticatePortal(compact, portals, null);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public PortalProfileOwnerBO authenticatePortal(String compact, OAuthPortalProperties portals,
            TenantIngressRequestContextVO ingress) {
        if (compact == null || compact.isBlank() || compact.length() > 16_384) {
            throw invalid("PORTAL_BEARER_REQUIRED");
        }
        OAuthPortalProperties.SessionBinding binding;
        VerifiedAccess proof;
        if (ingress == null) {
            binding = portalBinding(compact, portals);
            proof = verifier.verify(compact, binding.resource(), binding.clientId(), false);
        } else {
            proof = verifier.verifyIngress(compact, ingress.snapshot().humanIssuer());
            List<String> audiences = proof.claims().getAudience();
            if (audiences.size() != 1 || !TenantIngressPrincipalGuard.allows(ingress, proof.text("tenant_id"),
                    URI.create(proof.text("iss")), Set.copyOf(audiences), proof.text("client_id"))) {
                throw new OAuth2AuthenticationException(new OAuth2Error("TENANT_INGRESS_IDENTITY_MISMATCH"));
            }
            binding = portals.session(proof.realm());
            if (binding == null || !List.of(binding.resource().toASCIIString()).equals(audiences)
                    || !binding.clientId().equals(proof.text("client_id"))) {
                throw invalid("PORTAL_BEARER_NOT_BOUND");
            }
        }
        if (!"USER".equals(proof.text("principal_type"))
                || !Objects.equals(proof.realm().getBusinessTenantId(), binding.tenantId())
                || binding.issuer() != null && !binding.issuer().equals(proof.realm().getIssuer())
                || !scopes(proof).contains(PortalProfilePermissionMetadata.SCOPE)) {
            throw invalid("PORTAL_BEARER_NOT_BOUND");
        }
        if (ingress == null && proof.realm().isHumanIssuer()) {
            throw invalid("PORTAL_BEARER_NOT_BOUND");
        }
        CurrentFacts facts = current(proof, compact);
        if (facts.client().getClientType() != OAuthClient.ClientType.PUBLIC
                || !facts.client().getRedirectUris().contains(binding.redirectUri().toASCIIString())
                || !facts.token().getExpiresAt().isAfter(clock.instant())
                || !facts.authentication().getExpiresAt().isAfter(clock.instant())) {
            throw invalid("PORTAL_BEARER_NOT_CURRENT");
        }
        return new PortalProfileOwnerBO(proof.claims().getSubject(), tenant(proof.realm()));
    }

    private static OAuthPortalProperties.SessionBinding portalBinding(String compact, OAuthPortalProperties portals) {
        try {
            // Unverified fields only select the expected server configuration. The verifier checks all claims again.
            var claims = com.nimbusds.jwt.SignedJWT.parse(compact).getJWTClaimsSet();
            var issuer = claims.getIssuer();
            if (issuer == null) { throw invalid("PORTAL_BEARER_INVALID"); }
            var binding = portals.session(Long.valueOf(claims.getStringClaim("tenant_id")), URI.create(issuer));
            if (binding != null && List.of(binding.resource().toASCIIString()).equals(claims.getAudience())) {
                return binding;
            }
        } catch (java.text.ParseException | IllegalArgumentException failure) {
            throw invalid("PORTAL_BEARER_INVALID");
        }
        throw invalid("PORTAL_BEARER_NOT_BOUND");
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public Caller authenticateService(String compact, String requiredScope) {
        VerifiedAccess proof = verifier.verify(compact, properties.getResourceUri(), null, false);
        if (!"SERVICE".equals(proof.text("principal_type"))) { throw denied("AUTHORITY_SERVICE_REQUIRED"); }
        CurrentFacts facts = current(proof, compact);
        Set<String> scopes = scopes(proof);
        if (!scopes.contains(requiredScope)) { throw denied("AUTHORITY_SCOPE_REQUIRED"); }
        TrustedRealmBO platformRealm = facts.platformRealm();
        OAuthResourceBO source = resources.findBySource(platformRealm, proof.text("source_biz"),
                proof.text("source_app"), proof.text("source_env"))
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE)
                .orElseThrow(() -> denied("AUTHORITY_SOURCE_NOT_ACTIVE"));
        if (!Objects.equals(proof.text("app_id"), facts.client().getAppId())
                || !matchesSource(platformRealm, proof.realm(), source, facts.client())) {
            throw denied("AUTHORITY_SOURCE_BINDING_INVALID");
        }
        var principal = new ServiceIdentityPrincipal(proof.claims().getSubject(), tenant(proof.realm()), facts.client().getClientId(),
                proof.claims().getJWTID(), properties.getResourceUri(), facts.resource().getVersion(), scopes,
                source.getBizCode(), source.getAppCode(), source.getEnvironment(), proof.text("credential_id"),
                proof.claims().getIssueTime().toInstant(), proof.claims().getExpirationTime().toInstant(), facts.client().getAppId(),
                proof.realm().getBusinessTenantId() == null ? ServiceTokenContext.PLATFORM : ServiceTokenContext.TENANT);
        return new Caller(principal, proof.realm(), facts.client().getId(), source.getResourceUri(),
                facts.version().getRealm(), facts.version().getClient(), facts.authorization().getId(),
                facts.tokenDigest(), facts.token().getRetainUntil(), proof.keyId());
    }

    private boolean matchesSource(TrustedRealmBO platformRealm, TrustedRealmBO issuingRealm,
                                  OAuthResourceBO source, OAuthClientBO caller) {
        if (Objects.equals(source.getManagementClientId(), caller.getClientId())) {
            return true;
        }
        String appId = caller.getAppId();
        if (issuingRealm.getRealmType() != RealmTypeEnum.TENANT || issuingRealm.getBusinessTenantId() == null
                || caller.getPurpose() != OAuthClientPurposeEnum.SERVICE || caller.getClientType() != OAuthClient.ClientType.CONFIDENTIAL
                || appId == null || appId.isBlank() || !appId.equals(source.getAppCode())
                || source.getManagementClientPk() == null || source.getManagementClientId() == null) {
            return false;
        }
        // A tenant issuer uses a realm-local client ID for the same platform-registered service.
        return clients.findById(platformRealm, source.getManagementClientPk())
                .filter(manager -> source.getManagementClientId().equals(manager.getClientId())
                        && appId.equals(manager.getAppId())
                        && manager.getPurpose() == OAuthClientPurposeEnum.SERVICE
                        && manager.getClientType() == OAuthClient.ClientType.CONFIDENTIAL
                        && manager.getStatus() == OAuthClient.Status.ACTIVE)
                .isPresent();
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public IdentitySecurityStateResponse resolve(Caller caller, IdentitySecurityStateRequest request) {
        Objects.requireNonNull(caller, "caller"); Objects.requireNonNull(request, "request");
        IdentityStatePurpose purpose = Objects.requireNonNull(request.getPurpose(), "purpose");
        boolean refresh = purpose == IdentityStatePurpose.REFRESH_CONTEXT;
        if (!caller.principal().scopes().contains(IdentityAuthorityScopes.STATE_RESOLVE)
                || refresh && !caller.principal().scopes().contains(IdentityAuthorityScopes.REFRESH_CONTEXT)) {
            throw denied("AUTHORITY_TARGET_NOT_BOUND");
        }
        boolean owner = caller.sourceResource().equals(request.getExpectedResource());
        var delegation = purpose == IdentityStatePurpose.ACCESS_VALIDATION
                ? foreignBinding(caller, request.getExpectedResource()) : null;
        boolean multiTenantIngress = !owner && delegation == null && purpose == IdentityStatePurpose.ACCESS_VALIDATION
                && isMultiTenantIngressTarget(caller, request.getExpectedResource());
        if (!owner && delegation == null && !multiTenantIngress) { throw denied("AUTHORITY_TARGET_NOT_BOUND"); }
        if (!owner && delegation != null && request.getExpectedClientId() != null && !delegation.publicClientId().equals(request.getExpectedClientId())) {
            throw denied("AUTHORITY_FOREIGN_USER_CLIENT_NOT_BOUND");
        }
        return resolveTarget(caller.realm(), request, delegation, owner, multiTenantIngress);
    }

    /** Owner adapter for in-process unified Tianquan resources; external callers still require the dedicated SERVICE chain. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public IdentitySecurityStateResponse resolveOwnedResource(TrustedRealmBO realm, IdentitySecurityStateRequest request) {
        if (request == null || request.getPurpose() != IdentityStatePurpose.ACCESS_VALIDATION
                || request.getExpectedResource() == null) {
            throw denied("AUTHORITY_LOCAL_TARGET_NOT_BOUND");
        }
        URI expectedResource = request.getExpectedResource();
        boolean humanRealm = realm != null && OAuthHumanIssuerBindingBO.isHumanOrigin(realm.getIssuer());
        if (!humanRealm && !properties.isAcceptedResourceUri(expectedResource)) {
            var platformRealm = managementRealms.platformRealm();
            boolean registered = resources.findByResourceUri(platformRealm, expectedResource)
                    .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE)
                    .isPresent();
            if (!registered) {
                throw denied("AUTHORITY_LOCAL_TARGET_NOT_BOUND");
            }
        }
        return resolveTarget(realm, request);
    }

    private IdentitySecurityStateResponse resolveTarget(TrustedRealmBO expectedRealm, IdentitySecurityStateRequest request) {
        return resolveTarget(expectedRealm, request, null, true, false);
    }

    private IdentitySecurityStateResponse resolveTarget(TrustedRealmBO expectedRealm, IdentitySecurityStateRequest request,
            OAuthForeignUserAuthorityProperties.Binding delegation, boolean owner, boolean multiTenantIngress) {
        var purpose = request.getPurpose();
        boolean refresh = purpose == IdentityStatePurpose.REFRESH_CONTEXT;
        try {
            VerifiedAccess proof = verifier.verify(request.getAccessToken(), request.getExpectedResource(),
                    (owner || multiTenantIngress) ? request.getExpectedClientId() : delegation.publicClientId(), refresh);
            boolean direct = owner && expectedRealm.getIssuer().equals(proof.realm().getIssuer());
            boolean allowedMultiTenant = multiTenantIngress
                    && "USER".equals(proof.text("principal_type"))
                    && OAuthHumanIssuerBindingBO.isHumanOrigin(proof.realm().getIssuer())
                    && proof.realm().getHumanIssuerBinding() != null
                    && proof.realm().getHumanIssuerBinding().matchesClient(proof.text("client_id"), request.getExpectedResource());
            if (!direct && !allowedMultiTenant && (delegation == null || !"USER".equals(proof.text("principal_type"))
                    || !delegation.proofIssuer().equals(proof.realm().getIssuer())
                    || !delegation.publicClientId().equals(proof.text("client_id"))
                    || !sameTenantRealm(expectedRealm, proof.realm()))) {
                if (delegation == null) { throw denied("AUTHORITY_TENANT_NOT_BOUND"); }
                throw denied("AUTHORITY_FOREIGN_USER_PROOF_NOT_BOUND");
            }
            CurrentFacts facts = current(proof, request.getAccessToken());
            if (!direct && ((!allowedMultiTenant && !delegation.publicClientId().equals(facts.client().getClientId()))
                    || facts.client().getPurpose() != OAuthClientPurposeEnum.USER
                    || facts.client().getClientType() != OAuthClient.ClientType.PUBLIC)) {
                throw denied("AUTHORITY_FOREIGN_USER_CLIENT_NOT_BOUND");
            }
            if (refresh) { requireRefreshContext(request, proof, facts); }
            var response = IdentitySecurityStateResponse.builder().purpose(purpose).eligible(true).reasonCode("IDENTITY_STATE_CURRENT")
                    .issuer(proof.realm().getIssuer().toASCIIString()).resource(request.getExpectedResource().toASCIIString())
                    .clientId(facts.client().getClientId()).subject(proof.claims().getSubject())
                    .authorizationId(Long.toString(facts.authorization().getId()))
                    .authorizationExpiresAt(facts.authorization().getAbsoluteExpiresAt().getEpochSecond()).securityVersion(facts.version());
            if (facts.authentication() != null) {
                response.authenticationJti(proof.text("authn_jti"))
                        .authenticationExpiresAt(facts.authentication().getExpiresAt().getEpochSecond())
                        .refreshGeneration(Long.toString(facts.authorization().getRefreshGeneration()));
            }
            return response.build();
        } catch (OAuth2AuthenticationException rejected) {
            if ("temporarily_unavailable".equals(rejected.getError().getErrorCode())) { throw rejected; }
            return IdentitySecurityStateResponse.denied(purpose, "IDENTITY_STATE_REJECTED");
        }
    }

    public IdentityAuditReceipt appendAudit(Caller caller, TokenUsageAuditEvent event) {
        Objects.requireNonNull(caller, "caller"); Objects.requireNonNull(event, "event");
        if (!caller.principal().scopes().contains(IdentityAuthorityScopes.AUDIT_APPEND)) {
            throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND");
        }
        TrustedRealmBO target = caller.realm();
        if (!target.getIssuer().equals(event.issuer()) || !caller.sourceResource().toASCIIString().equals(event.resource())) {
            URI resource;
            try { resource = URI.create(event.resource()); }
            catch (IllegalArgumentException invalid) { throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND"); }
            var delegation = foreignBinding(caller, resource);
            if (delegation != null) {
                if (delegation.targetIssuer() == null
                        || !delegation.targetIssuer().toASCIIString().equals(event.issuer().toASCIIString())
                        || !auditClientMatches(delegation, event)) { throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND"); }
                target = verifier.resolveHumanIssuer(delegation.targetIssuer());
                if (!sameTenantRealm(caller.realm(), target)
                        || !target.getHumanIssuerBinding().matchesClient(delegation.publicClientId(), delegation.targetResource())) {
                    throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND");
                }
            } else if (isMultiTenantIngressTarget(caller, resource)
                    && event.issuer() != null && OAuthHumanIssuerBindingBO.isHumanOrigin(event.issuer())) {
                target = verifier.resolveHumanIssuer(event.issuer());
                if (target.getHumanIssuerBinding() == null) {
                    throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND");
                }
            } else {
                throw denied("AUTHORITY_AUDIT_TARGET_NOT_BOUND");
            }
        }
        var receipt = auditDelivery.append(target, caller.clientPk(), caller.realm().getIssuer().toASCIIString(),
                event.resource(), event);
        return new IdentityAuditReceipt(receipt.getReceiptId(), receipt.getEventId(), receipt.getEventFingerprint(),
                receipt.getSourceIssuer(), caller.principal().clientId(), receipt.getSourceResourceUri(), receipt.getOutcome(), receipt.getConfirmedAt());
    }

    private static boolean auditClientMatches(OAuthForeignUserAuthorityProperties.Binding delegation, TokenUsageAuditEvent event) {
        if (event.clientRef() != null) { return Digests.sha256Hex(delegation.publicClientId()).equals(event.clientRef()); }
        return "FAILED".equals(event.result()) && event.subjectRef() == null && event.tokenRef() == null;
    }

    private static boolean isMultiTenantIngressTarget(Caller caller, URI targetResource) {
        if (caller == null || targetResource == null || !"https".equals(targetResource.getScheme())
                || targetResource.getHost() == null || targetResource.getRawQuery() != null || targetResource.getFragment() != null) {
            return false;
        }
        String appCode = caller.principal().sourceAppCode();
        String path = targetResource.getRawPath();
        if (appCode == null || appCode.isBlank() || path == null) {
            return false;
        }
        return switch (appCode) {
            case "tianshu" -> "/tianshu/api".equals(path);
            case "yuheng" -> "/yuheng/api".equals(path);
            case "tianquan-jianshen" -> "/jianshen/api".equals(path) || "/portal/api".equals(path);
            case "yaoguang" -> "/yaoguang/api".equals(path) || "/portal/api".equals(path);
            case "tianji" -> "/tianji/api".equals(path);
            default -> ("/" + appCode + "/api").equals(path);
        };
    }

    private static boolean sameTenantRealm(TrustedRealmBO source, TrustedRealmBO target) {
        return target.getRealmType() == RealmTypeEnum.TENANT
                && Objects.equals(source.getRealmKey(), target.getRealmKey())
                && Objects.equals(source.getStorageIssuer(), target.getStorageIssuer())
                && Objects.equals(source.getBusinessTenantId(), target.getBusinessTenantId())
                && Objects.equals(source.getStoragePartitionId(), target.getStoragePartitionId())
                && Objects.equals(source.getTrustVersion(), target.getTrustVersion());
    }

    private OAuthForeignUserAuthorityProperties.Binding foreignBinding(Caller caller, URI target) {
        Instant now = clock.instant();
        var principal = caller.principal();
        var realm = caller.realm();
        realm.validateTrustedPartition();
        if (realm.getRealmType() != RealmTypeEnum.TENANT || principal.scopeContext() != ServiceTokenContext.TENANT
                || caller.clientPk() <= 0 || !principal.expiresAt().isAfter(now)
                || !Objects.equals(principal.tenantId(), tenant(realm))) {
            return null;
        }
        return foreignUserAuthority.bindings().stream().filter(binding -> binding.issuer().toASCIIString().equals(realm.getIssuer().toASCIIString()) && Objects.equals(binding.tenantId(), realm.getBusinessTenantId())
                && binding.callerClientId().equals(principal.clientId()) && binding.callerAppId().equals(principal.appId())
                && binding.callerSourceResource().toASCIIString().equals(caller.sourceResource().toASCIIString())
                && target != null && binding.targetResource().toASCIIString().equals(target.toASCIIString()))
                .findFirst().orElse(null);
    }

    /** The local producer identity comes from the owner's registered resource, never event fields. */
    public IdentityAuditReceipt appendOwnedAudit(TrustedRealmBO realm, TokenUsageAuditEvent event) {
        Objects.requireNonNull(realm, "realm").validateTrustedPartition();
        if (event == null || event.resource() == null || event.resource().isBlank()
                || !realm.getIssuer().equals(event.issuer())) { throw denied("AUTHORITY_LOCAL_AUDIT_NOT_BOUND"); }
        URI eventResource;
        try {
            eventResource = URI.create(event.resource());
        } catch (IllegalArgumentException invalid) {
            throw denied("AUTHORITY_LOCAL_AUDIT_NOT_BOUND");
        }
        var platformRealm = managementRealms.platformRealm();
        var resource = resources.findByResourceUri(platformRealm, eventResource)
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE)
                .or(() -> (properties.isAcceptedResourceUri(eventResource) || OAuthHumanIssuerBindingBO.isHumanOrigin(realm.getIssuer()))
                        ? resources.findByResourceUri(platformRealm, properties.getResourceUri())
                                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE)
                        : Optional.empty())
                .orElseThrow(() -> denied("AUTHORITY_LOCAL_RESOURCE_NOT_ACTIVE"));
        Long ownerPk = resource.getManagementClientPk();
        if (ownerPk == null || ownerPk <= 0) { throw denied("AUTHORITY_LOCAL_CLIENT_NOT_ACTIVE"); }
        // Resource ownership is registered in the platform partition; the audited event stays in its verified realm.
        var client = clients.findById(platformRealm, ownerPk)
                .filter(value -> Objects.equals(ownerPk, value.getId())
                        && Objects.equals(resource.getManagementClientId(), value.getClientId())
                        && value.getPurpose() == OAuthClientPurposeEnum.SERVICE
                        && value.getClientType() == OAuthClient.ClientType.CONFIDENTIAL
                        && value.getStatus() == OAuthClient.Status.ACTIVE)
                .orElseThrow(() -> denied("AUTHORITY_LOCAL_CLIENT_NOT_ACTIVE"));
        var receipt = auditDelivery.append(realm, client.getId(), realm.getIssuer().toASCIIString(), event.resource(), event);
        return new IdentityAuditReceipt(receipt.getReceiptId(), receipt.getEventId(), receipt.getEventFingerprint(),
                receipt.getSourceIssuer(), client.getClientId(), receipt.getSourceResourceUri(), receipt.getOutcome(), receipt.getConfirmedAt());
    }

    /** Captures only the facts needed to recheck a verified USER; no bearer is retained. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    StoredUserExecutionProof captureExecutionUser(Caller caller, URI resource, String userToken) {
        return captureExecutionUser(caller, resource, userToken, IdentityAuthorityScopes.EXECUTION_GRANT_ISSUE);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    StoredUserExecutionProof captureExecutionUser(Caller caller, URI resource, String userToken, String requiredScope) {
        requireExecutionPrimary();
        Objects.requireNonNull(caller, "caller");
        caller.realm().validateTrustedPartition();
        if (requiredScope == null || !Set.of(IdentityAuthorityScopes.EXECUTION_GRANT_ISSUE,
                IdentityAuthorityScopes.EXECUTION_GRANT_REVOKE).contains(requiredScope)
                || caller.clientPk() <= 0 || caller.principal().scopeContext() != ServiceTokenContext.TENANT
                || !Objects.equals(caller.principal().tenantId(), tenant(caller.realm()))
                || !caller.principal().scopes().contains(requiredScope)
                || !caller.principal().expiresAt().isAfter(clock.instant()) || resource == null
                || !caller.sourceResource().toASCIIString().equals(resource.toASCIIString())) {
            throw denied("EXECUTION_USER_SOURCE_NOT_BOUND");
        }
        VerifiedAccess proof = verifier.verify(userToken, resource, null, false);
        if (!"USER".equals(proof.text("principal_type"))
                || !caller.realm().getIssuer().toASCIIString().equals(proof.realm().getIssuer().toASCIIString())
                || !Objects.equals(caller.realm().getBusinessTenantId(), proof.realm().getBusinessTenantId())
                || !Objects.equals(caller.realm().getTrustVersion(), proof.realm().getTrustVersion())) {
            throw denied("EXECUTION_USER_REALM_NOT_BOUND");
        }
        CurrentFacts facts = current(proof, userToken);
        requireExecutionLifetime(facts);
        var stored = new StoredUserExecutionProof(proof.realm().getIssuer().toASCIIString(),
                proof.realm().getBusinessTenantId(), proof.realm().getTrustVersion(), proof.claims().getSubject(),
                resource.toASCIIString(), proof.clientPk(), facts.client().getClientId(), proof.authorizationId(),
                facts.tokenDigest(), proof.claims().getJWTID(), proof.keyId(), scopes(proof),
                facts.version().getRealm(), facts.version().getClient(), facts.version().getSubject(),
                Digests.sha256Hex(proof.text("authn_jti")), proof.text("acr"), number(proof, "auth_time"),
                number(proof, "authn_expires_at"), number(proof, "authorization_expires_at"),
                refreshGeneration(proof), facts.token().getRetainUntil());
        requireExecutionTokenEvidence(facts.token(), stored);
        return stored;
    }

    /** Call only with evidence loaded from an owner-controlled, run-bound execution grant. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    ExecutionUserCurrent recheckExecutionUser(TrustedRealmBO realm, StoredUserExecutionProof stored) {
        requireExecutionPrimary();
        Objects.requireNonNull(stored, "stored");
        stored.requireRealm(realm);
        verifier.requireRecordedKey(realm, stored.signingKeyId());
        var version = OAuthSecurityVersionBO.builder().realm(stored.realmGeneration()).client(stored.clientGeneration())
                .subject(stored.subjectGeneration()).build();
        var recorded = new CurrentAccessFacts(realm, true, stored.subject(), stored.clientPk(), stored.clientId(),
                stored.authorizationId(), List.of(stored.resourceUri()), stored.tokenJti(), stored.signingKeyId(),
                stored.scopes(), version, stored.acr(), stored.authenticationTime(), stored.authenticationExpiresAt(),
                stored.authorizationExpiresAt(), stored.refreshGeneration(), 0);
        CurrentFacts facts = currentByDigest(recorded, stored.tokenDigest(), stored.authenticationJtiDigest());
        requireExecutionLifetime(facts);
        requireExecutionTokenEvidence(facts.token(), stored);
        Instant validUntil = facts.authorization().getAbsoluteExpiresAt();
        if (facts.authentication().getExpiresAt().isBefore(validUntil)) validUntil = facts.authentication().getExpiresAt();
        if (facts.token().getRetainUntil().isBefore(validUntil)) validUntil = facts.token().getRetainUntil();
        if (stored.tokenRetainUntil().isBefore(validUntil)) validUntil = stored.tokenRetainUntil();
        if (Instant.ofEpochSecond(stored.authenticationExpiresAt()).isBefore(validUntil)) {
            validUntil = Instant.ofEpochSecond(stored.authenticationExpiresAt());
        }
        if (Instant.ofEpochSecond(stored.authorizationExpiresAt()).isBefore(validUntil)) {
            validUntil = Instant.ofEpochSecond(stored.authorizationExpiresAt());
        }
        if (!validUntil.isAfter(clock.instant())) throw invalid("EXECUTION_USER_PROOF_EXPIRED");
        return new ExecutionUserCurrent(stored.issuer(), stored.tenantId(), stored.subject(), stored.resourceUri(),
                stored.scopes(), validUntil);
    }

    /** Captures a verified SERVICE subject without retaining its bearer credential. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    StoredServiceExecutionProof captureExecutionService(Caller caller, URI resource, String serviceToken) {
        requireExecutionPrimary();
        Objects.requireNonNull(caller, "caller");
        Objects.requireNonNull(caller.realm(), "realm").validateTrustedPartition();
        var principal = Objects.requireNonNull(caller.principal(), "principal");
        Instant now = clock.instant();
        if (caller.clientPk() <= 0 || caller.sourceResource() == null || resource == null
                || !caller.sourceResource().toASCIIString().equals(resource.toASCIIString())
                || principal.scopeContext() != ServiceTokenContext.TENANT
                || !Objects.equals(principal.tenantId(), tenant(caller.realm()))
                || !principal.resourceUri().toASCIIString().equals(properties.getResourceUri().toASCIIString())
                || !principal.scopes().contains(IdentityAuthorityScopes.SERVICE_EXECUTION_GRANT_ISSUE)
                || !principal.expiresAt().isAfter(now) || caller.realmGeneration() == null || caller.realmGeneration() < 0
                || caller.clientGeneration() == null || caller.clientGeneration() < 0
                || caller.authorizationId() == null || caller.authorizationId() <= 0 || caller.tokenDigest() == null
                || !caller.tokenDigest().matches("[0-9a-f]{64}") || caller.tokenRetainUntil() == null
                || !caller.tokenRetainUntil().isAfter(now) || caller.signingKeyId() == null
                || !caller.signingKeyId().matches("[A-Za-z0-9_-]{1,128}")) {
            throw denied("EXECUTION_SERVICE_SOURCE_NOT_BOUND");
        }
        var source = new ExecutionGrantEnvelope.ServiceBinding(caller.clientPk(), principal.clientId(), principal.appId(),
                principal.sourceBizCode(), principal.sourceAppCode(), principal.sourceEnvironment(),
                caller.sourceResource().toASCIIString());
        requireCurrentServiceFacts(caller.realm(), new CurrentServiceEvidence(source, caller.realmGeneration(),
                caller.clientGeneration(), caller.authorizationId(), caller.tokenDigest(), principal.tokenId(),
                caller.tokenRetainUntil(), caller.signingKeyId()), IdentityAuthorityScopes.SERVICE_EXECUTION_GRANT_ISSUE);

        VerifiedAccess proof = verifier.verify(serviceToken, resource, null, false);
        if (!"SERVICE".equals(proof.text("principal_type"))
                || !caller.realm().getIssuer().toASCIIString().equals(proof.realm().getIssuer().toASCIIString())
                || !Objects.equals(caller.realm().getBusinessTenantId(), proof.realm().getBusinessTenantId())
                || !Objects.equals(caller.realm().getTrustVersion(), proof.realm().getTrustVersion())
                || proof.claims().getExpirationTime() == null
                || !proof.claims().getExpirationTime().toInstant().isAfter(clock.instant())) {
            throw denied("EXECUTION_SERVICE_REALM_NOT_BOUND");
        }
        CurrentFacts facts = current(proof, serviceToken);
        var workerSource = resources.findBySource(facts.platformRealm(), proof.text("source_biz"),
                        proof.text("source_app"), proof.text("source_env"))
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE
                        && Objects.equals(value.getManagementClientId(), facts.client().getClientId())
                        && Objects.equals(proof.text("app_id"), facts.client().getAppId()))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_SOURCE_INVALID"));
        var stored = new StoredServiceExecutionProof(proof.realm().getIssuer().toASCIIString(),
                proof.realm().getBusinessTenantId(), proof.realm().getTrustVersion(), proof.claims().getSubject(),
                resource.toASCIIString(), number(proof, "resource_version"), proof.clientPk(), facts.client().getClientId(),
                proof.text("app_id"), proof.text("source_biz"), proof.text("source_app"), proof.text("source_env"),
                workerSource.getResourceUri().toASCIIString(), proof.text("credential_id"), proof.authorizationId(),
                facts.tokenDigest(), proof.claims().getJWTID(), proof.keyId(), scopes(proof),
                facts.version().getRealm(), facts.version().getClient(), facts.token().getRetainUntil());
        recheckExecutionService(caller.realm(), stored);
        Instant finished = clock.instant();
        if (!principal.expiresAt().isAfter(finished) || !proof.claims().getExpirationTime().toInstant().isAfter(finished)) {
            throw invalid("EXECUTION_SERVICE_PROOF_EXPIRED");
        }
        return stored;
    }

    /** Call only with evidence loaded from an owner-controlled, run-bound execution grant. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    ExecutionServiceCurrent recheckExecutionService(TrustedRealmBO realm, StoredServiceExecutionProof stored) {
        requireExecutionPrimary();
        Objects.requireNonNull(stored, "stored").requireRealm(realm);
        var source = new ExecutionGrantEnvelope.ServiceBinding(stored.clientPk(), stored.clientId(), stored.appId(),
                stored.businessCode(), stored.applicationCode(), stored.environment(), stored.sourceResourceUri());
        var evidence = new CurrentServiceEvidence(source, stored.realmGeneration(), stored.clientGeneration(),
                stored.authorizationId(), stored.tokenDigest(), stored.tokenJti(), stored.tokenRetainUntil(), stored.signingKeyId());
        Instant tokenRetainUntil = requireCurrentServiceFacts(realm, evidence, stored.scopes(), URI.create(stored.resourceUri()), stored);
        Instant validUntil = tokenRetainUntil.isBefore(stored.tokenRetainUntil()) ? tokenRetainUntil : stored.tokenRetainUntil();
        if (!validUntil.isAfter(clock.instant())) throw invalid("EXECUTION_SERVICE_PROOF_EXPIRED");
        return new ExecutionServiceCurrent(stored.issuer(), stored.tenantId(), stored.subject(), stored.resourceUri(),
                stored.sourceResourceUri(), stored.scopes(), validUntil);
    }

    /** Rechecks the authenticated SERVICE in the same primary transaction as the grant operation. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    void requireExecutionService(Caller caller, ExecutionGrantEnvelope.ServiceBinding binding,
                                 StoredUserExecutionProof user, String requiredScope) {
        requireExecutionPrimary();
        if (!binding.matches(caller, user, requiredScope, clock.instant())) throw denied("EXECUTION_SERVICE_NOT_BOUND");
        var evidence = new CurrentServiceEvidence(binding, caller.realmGeneration(), caller.clientGeneration(),
                caller.authorizationId(), caller.tokenDigest(), caller.principal().tokenId(), caller.tokenRetainUntil(),
                caller.signingKeyId());
        requireCurrentServiceFacts(caller.realm(), evidence, requiredScope);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    void requireServiceExecutionCaller(Caller caller, ExecutionGrantEnvelope.ServiceBinding binding,
                                       StoredServiceExecutionProof subject, String requiredScope) {
        requireExecutionPrimary();
        if (!binding.matches(caller, subject, requiredScope, clock.instant())) throw denied("EXECUTION_SERVICE_NOT_BOUND");
        var evidence = new CurrentServiceEvidence(binding, caller.realmGeneration(), caller.clientGeneration(),
                caller.authorizationId(), caller.tokenDigest(), caller.principal().tokenId(), caller.tokenRetainUntil(),
                caller.signingKeyId());
        requireCurrentServiceFacts(caller.realm(), evidence, requiredScope);
    }

    /** Rechecks the original issuing service without retaining its bearer. */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    void requireRecordedExecutionSource(TrustedRealmBO realm, ExecutionGrantEnvelope envelope, String requiredScope) {
        requireExecutionPrimary();
        envelope.user().requireRealm(realm);
        var evidence = new CurrentServiceEvidence(envelope.source(), envelope.sourceRealmGeneration(),
                envelope.sourceClientGeneration(), envelope.sourceAuthorizationId(), envelope.sourceTokenDigest(),
                envelope.sourceTokenJti(), envelope.sourceTokenRetainUntil(), envelope.sourceSigningKeyId());
        requireCurrentServiceFacts(realm, evidence, requiredScope);
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    void requireRecordedServiceExecutionSource(TrustedRealmBO realm, ServiceExecutionGrantEnvelope envelope, String requiredScope) {
        requireExecutionPrimary();
        envelope.subject().requireRealm(realm);
        var evidence = new CurrentServiceEvidence(envelope.source(), envelope.sourceRealmGeneration(),
                envelope.sourceClientGeneration(), envelope.sourceAuthorizationId(), envelope.sourceTokenDigest(),
                envelope.sourceTokenJti(), envelope.sourceTokenRetainUntil(), envelope.sourceSigningKeyId());
        requireCurrentServiceFacts(realm, evidence, requiredScope);
    }

    private void requireCurrentServiceFacts(TrustedRealmBO realm, CurrentServiceEvidence evidence, String requiredScope) {
        if (requiredScope == null || !requiredScope.matches("[A-Za-z0-9:._-]{1,128}")) {
            throw invalid("EXECUTION_SERVICE_PROOF_INVALID");
        }
        requireCurrentServiceFacts(realm, evidence, Set.of(requiredScope), properties.getResourceUri(), null);
    }

    private Instant requireCurrentServiceFacts(TrustedRealmBO realm, CurrentServiceEvidence evidence,
            Set<String> requiredScopes, URI targetResource, StoredServiceExecutionProof subject) {
        var binding = evidence.binding();
        Instant now = clock.instant();
        if (requiredScopes == null || requiredScopes.isEmpty() || targetResource == null
                || !evidence.tokenRetainUntil().isAfter(now)) throw invalid("EXECUTION_SERVICE_PROOF_INVALID");
        verifier.requireRecordedKey(realm, evidence.signingKeyId());
        OAuthClientBO client = clients.findById(realm, binding.clientPk())
                .filter(value -> value.getStatus() == OAuthClient.Status.ACTIVE && value.getPurpose() == OAuthClientPurposeEnum.SERVICE
                        && binding.clientId().equals(value.getClientId()) && binding.appId().equals(value.getAppId())
                        && value.getAllowedScopes().containsAll(requiredScopes)
                        && (subject == null || value.getCredentialVersion() != null && value.getCredentialVersion() >= 0
                        && subject.credentialId().equals(value.getId() + ":" + value.getCredentialVersion())))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_CLIENT_INACTIVE"));
        OAuthAuthorizationBO family = authorizations.findById(realm, evidence.authorizationId())
                .filter(value -> ("ACTIVE".equals(value.getStatus()) || "EXPIRED".equals(value.getStatus())
                            && value.getAbsoluteExpiresAt() != null && !value.getAbsoluteExpiresAt().isAfter(now))
                        && value.getRevokedAt() == null && Objects.equals(value.getClientPk(), client.getId())
                        && "SERVICE".equals(value.getPrincipalType()) && binding.clientId().equals(value.getPrincipalName())
                        && value.getAudiences().equals(List.of(targetResource.toASCIIString()))
                        && value.getAuthorizedScopes().containsAll(requiredScopes))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_AUTHORIZATION_INVALID"));
        OAuthTokenBO token = tokens.findByTokenDigest(realm, evidence.tokenDigest())
                .filter(value -> value.getTokenType() == OAuthTokenTypeEnum.ACCESS && value.getRevokedAt() == null
                        && Objects.equals(value.getAuthorizationPk(), family.getId()) && evidence.tokenJti().equals(value.getJti())
                        && value.getRetainUntil() != null && value.getRetainUntil().isAfter(now))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_TOKEN_INVALID"));
        TrustedRealmBO platformRealm = managementRealms.platformRealm();
        resources.findBySource(platformRealm, binding.businessCode(),
                        binding.applicationCode(), binding.environment())
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE
                        && binding.resourceUri().equals(value.getResourceUri().toASCIIString())
                        && binding.clientId().equals(value.getManagementClientId()))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_SOURCE_INVALID"));
        var target = resources.findByResourceUri(platformRealm, targetResource)
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE
                        && (subject == null || subject.resourceUri().equals(value.getResourceUri().toASCIIString())
                        && subject.resourceVersion() == value.getVersion()))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_TARGET_INVALID"));
        grants.findGrant(realm, client.getId(), target.getResourceServerId(), ResourceGrantType.CLIENT_CREDENTIALS)
                .filter(value -> value.getStatus() == ClientResourceGrant.Status.ACTIVE
                        && value.getResourceVersion() == target.getVersion() && value.getAllowedScopes().containsAll(requiredScopes))
                .orElseThrow(() -> invalid("EXECUTION_SERVICE_GRANT_INVALID"));
        generation(realm, OAuthSecurityTargetEnum.REALM, "self", evidence.realmGeneration());
        generation(realm, OAuthSecurityTargetEnum.CLIENT, Long.toString(client.getId()), evidence.clientGeneration());
        for (var revoked : List.of(Map.entry(OAuthSecurityTargetEnum.JTI, evidence.tokenJti()),
                Map.entry(OAuthSecurityTargetEnum.AUTHORIZATION, Long.toString(family.getId())),
                Map.entry(OAuthSecurityTargetEnum.KID, evidence.signingKeyId()))) {
            if (revocations.findByTarget(realm, revoked.getKey(), revoked.getValue()).isPresent()) {
                throw invalid("EXECUTION_SERVICE_REVOKED");
            }
        }
        var metadata = token.getMetadata();
        var claims = metadata == null ? null : metadata.getClaims();
        var version = claims == null ? null : claims.getSecurityVersion();
        if (metadata == null || metadata.getSchemaVersion() != 1 || metadata.isInvalidated() || claims == null
                || claims.getTokenUse() != OAuthTokenTypeEnum.ACCESS || claims.getIssuer() == null
                || !realm.getIssuer().toASCIIString().equals(claims.getIssuer().toASCIIString())
                || !Set.of(targetResource).equals(claims.getAudience())
                || !binding.clientId().equals(claims.getSubject()) || !"SERVICE".equals(claims.getPrincipalType())
                || !"TENANT".equals(claims.getScopeContext()) || !realm.getBusinessTenantId().equals(claims.getTenantId())
                || !binding.clientId().equals(claims.getClientId()) || !binding.appId().equals(claims.getAppId())
                || !Long.toString(binding.clientPk()).equals(claims.getClientRegistrationId())
                || !Long.toString(family.getId()).equals(claims.getAuthorizationId()) || !evidence.tokenJti().equals(claims.getJti())
                || !binding.businessCode().equals(claims.getSourceBiz()) || !binding.applicationCode().equals(claims.getSourceApp())
                || !binding.environment().equals(claims.getSourceEnv()) || claims.getScope() == null
                || !claims.getScope().containsAll(requiredScopes) || claims.getResourceVersion() == null
                || claims.getResourceVersion() != target.getVersion() || version == null
                || version.getRealm() != evidence.realmGeneration() || version.getClient() != evidence.clientGeneration()
                || version.getSubject() != null || subject != null && (!subject.scopes().equals(claims.getScope())
                || !subject.credentialId().equals(claims.getCredentialId())
                || claims.getAudience().size() != 1
                || !subject.resourceUri().equals(claims.getAudience().iterator().next().toASCIIString()))) {
            throw invalid("EXECUTION_SERVICE_PROOF_MISMATCH");
        }
        return token.getRetainUntil();
    }

    private void requireExecutionLifetime(CurrentFacts facts) {
        if (facts.authentication() == null || !"ACTIVE".equals(facts.authentication().getStatus())
                || facts.authentication().getExpiresAt() == null
                || !facts.authentication().getExpiresAt().isAfter(clock.instant())
                || facts.token().getRetainUntil() == null || !facts.token().getRetainUntil().isAfter(clock.instant())) {
            throw invalid("EXECUTION_USER_PROOF_EXPIRED");
        }
    }

    private void requireExecutionPrimary() {
        OAuthExecutionPrimaryGuard guard = executionPrimary;
        if (guard == null) throw new OAuth2AuthenticationException(
                new OAuth2Error("temporarily_unavailable", "EXECUTION_AUTHORITY_PRIMARY_REQUIRED", null));
        guard.requirePrimaryTransaction();
    }

    private static void requireExecutionTokenEvidence(OAuthTokenBO token, StoredUserExecutionProof stored) {
        var metadata = token.getMetadata();
        var claims = metadata == null ? null : metadata.getClaims();
        var security = claims == null ? null : claims.getSecurityVersion();
        if (metadata == null || metadata.getSchemaVersion() != 1 || metadata.isInvalidated() || claims == null
                || claims.getTokenUse() != OAuthTokenTypeEnum.ACCESS || claims.getIssuer() == null
                || !stored.issuer().equals(claims.getIssuer().toASCIIString())
                || !Set.of(URI.create(stored.resourceUri())).equals(claims.getAudience())
                || !stored.subject().equals(claims.getSubject()) || !Long.valueOf(stored.tenantId()).equals(claims.getTenantId())
                || !"USER".equals(claims.getPrincipalType()) || !"TENANT".equals(claims.getScopeContext())
                || !stored.clientId().equals(claims.getClientId())
                || !Long.toString(stored.clientPk()).equals(claims.getClientRegistrationId())
                || !Long.toString(stored.authorizationId()).equals(claims.getAuthorizationId())
                || !stored.tokenJti().equals(claims.getJti()) || !stored.scopes().equals(claims.getScope())
                || claims.getAuthenticationJti() == null
                || !stored.authenticationJtiDigest().equals(Digests.sha256Hex(claims.getAuthenticationJti()))
                || !stored.acr().equals(claims.getAcr()) || claims.getAuthTime() == null
                || stored.authenticationTime() != claims.getAuthTime().getEpochSecond()
                || !Long.valueOf(stored.authorizationExpiresAt()).equals(claims.getAuthorizationExpiresAt())
                || !Long.toString(stored.refreshGeneration()).equals(claims.getRefreshGeneration())
                || security == null || security.getRealm() != stored.realmGeneration()
                || security.getClient() != stored.clientGeneration()
                || !Long.valueOf(stored.subjectGeneration()).equals(security.getSubject())) {
            throw invalid("EXECUTION_USER_PROOF_MISMATCH");
        }
    }

    private CurrentFacts current(VerifiedAccess proof, String compact) {
        boolean user = "USER".equals(proof.text("principal_type"));
        String authenticationDigest = user
                ? Digests.sha256Hex(proof.text("authn_jti")) : null;
        var observed = new CurrentAccessFacts(proof.realm(), user, proof.claims().getSubject(), proof.clientPk(),
                proof.text("client_id"), proof.authorizationId(), List.copyOf(proof.claims().getAudience()),
                proof.claims().getJWTID(), proof.keyId(), scopes(proof), version(proof, user),
                user ? proof.text("acr") : null, user ? number(proof, "auth_time") : 0,
                user ? number(proof, "authn_expires_at") : 0, user ? number(proof, "authorization_expires_at") : 0,
                user ? refreshGeneration(proof) : 0, user ? 0 : number(proof, "resource_version"));
        return currentByDigest(observed, Digests.sha256Hex(compact), authenticationDigest);
    }

    private java.util.Optional<OAuthResourceBO> currentResource(TrustedRealmBO realm, TrustedRealmBO platform,
            boolean user, OAuthClientBO client, URI target) {
        var binding = realm.getHumanIssuerBinding();
        if (!user || !realm.isHumanIssuer() || binding == null || !binding.managed()) {
            return resources.findByResourceUri(platform, target);
        }
        var owner = binding.resourceOwner(client.getClientId(), target);
        return owner == null ? java.util.Optional.empty()
                : resources.findByResourceServerId(platform, owner.resourceServerId()).filter(owner::matches);
    }

    private CurrentFacts currentByDigest(CurrentAccessFacts access, String tokenDigest, String authenticationDigest) {
        TrustedRealmBO realm = access.realm();
        boolean user = access.user();
        OAuthClientBO client = clients.findById(realm, access.clientPk())
                .filter(value -> value.getStatus() == OAuthClient.Status.ACTIVE && value.getClientId().equals(access.clientId())
                        && (value.getPurpose() == OAuthClientPurposeEnum.USER) == user)
                .filter(realm::permitsProtocolClient)
                .orElseThrow(() -> invalid("JWT_CLIENT_NOT_ACTIVE"));
        OAuthAuthorizationBO family = authorizations.findById(realm, access.authorizationId())
                .filter(value -> "ACTIVE".equals(value.getStatus()) && value.getAbsoluteExpiresAt().isAfter(clock.instant())
                        && Objects.equals(value.getClientPk(), client.getId())
                        && Objects.equals(value.getPrincipalName(), access.subject())
                        && Objects.equals(value.getPrincipalType(), user ? "USER" : "SERVICE")
                        && value.getAudiences().equals(access.audiences()))
                .orElseThrow(() -> invalid("JWT_AUTHORIZATION_NOT_ACTIVE"));
        var token = tokens.findByTokenDigest(realm, tokenDigest)
                .filter(value -> value.getTokenType() == OAuthTokenTypeEnum.ACCESS && value.getRevokedAt() == null
                        && Objects.equals(value.getAuthorizationPk(), family.getId()) && Objects.equals(value.getJti(), access.tokenJti()))
                .orElseThrow(() -> invalid("JWT_TOKEN_FACT_MISSING"));
        URI target = URI.create(access.audiences().getFirst());
        TrustedRealmBO platformRealm = managementRealms.platformRealm();
        OAuthResourceBO resource = currentResource(realm, platformRealm, user, client, target)
                .filter(value -> value.getStatus() == ResourceServerStatus.ACTIVE)
                .orElseThrow(() -> invalid("JWT_RESOURCE_NOT_ACTIVE"));
        if (!user && access.resourceVersion() != resource.getVersion()) { throw invalid("JWT_RESOURCE_VERSION_STALE"); }
        var grant = grants.findGrant(realm, client.getId(), resource.getResourceServerId(),
                        user ? ResourceGrantType.USER_DELEGATION : ResourceGrantType.CLIENT_CREDENTIALS)
                .filter(value -> value.getStatus() == ClientResourceGrant.Status.ACTIVE
                        && value.getResourceVersion() == resource.getVersion())
                .orElseThrow(() -> invalid("JWT_RESOURCE_GRANT_NOT_ACTIVE"));
        Set<String> requestedScopes = access.scopes();
        Set<String> resourceScopes = new TreeSet<>(requestedScopes);
        if (user) { resourceScopes.removeAll(Set.of("openid", "profile", "email")); }
        if (!family.getAuthorizedScopes().containsAll(requestedScopes) || !client.getAllowedScopes().containsAll(requestedScopes)
                || !grant.getAllowedScopes().containsAll(resourceScopes)) {
            throw invalid("JWT_SCOPE_NO_LONGER_ALLOWED");
        }
        OAuthSecurityVersionBO version = access.version();
        generation(realm, OAuthSecurityTargetEnum.REALM, "self", version.getRealm());
        generation(realm, OAuthSecurityTargetEnum.CLIENT, Long.toString(client.getId()), version.getClient());
        if (user) { generation(realm, OAuthSecurityTargetEnum.SUBJECT, access.subject(), version.getSubject()); }
        for (var revoked : List.of(Map.entry(OAuthSecurityTargetEnum.JTI, access.tokenJti()),
                Map.entry(OAuthSecurityTargetEnum.AUTHORIZATION, Long.toString(family.getId())), Map.entry(OAuthSecurityTargetEnum.KID, access.keyId()))) {
            if (revocations.findByTarget(realm, revoked.getKey(), revoked.getValue()).isPresent()) { throw invalid("JWT_REVOKED"); }
        }
        OAuthAuthenticationBO authentication = null;
        if (user) {
            users.findByIdentitySub(access.subject()).filter(value -> value.status() == IdentityUserStatus.ACTIVE)
                    .orElseThrow(() -> invalid("JWT_ACCOUNT_NOT_ACTIVE"));
            var membership = memberships.resolve(access.subject(), tenant(realm));
            if (membership == null || membership.status() != TenantMembershipPort.MembershipStatus.ACTIVE) { throw invalid("JWT_MEMBERSHIP_NOT_ACTIVE"); }
            String jtiDigest = authenticationDigest;
            if (jtiDigest == null || !jtiDigest.matches("[0-9a-f]{64}")) { throw invalid("JWT_AUTHENTICATION_BINDING_INVALID"); }
            if (!Objects.equals(jtiDigest, family.getAuthenticationJtiDigest())) { throw invalid("JWT_AUTHENTICATION_BINDING_INVALID"); }
            authentication = authentications.findByJtiDigest(realm, jtiDigest)
                    .filter(value -> !"REVOKED".equals(value.getStatus()) && value.getRevokedAt() == null
                            && value.getSubject().equals(access.subject())
                            && value.getAcr().equals(access.acr())
                            && value.getAuthenticatedAt().getEpochSecond() == access.authenticationTime()
                            && value.getSubjectGeneration().equals(version.getSubject()) && value.getRealmGeneration() == version.getRealm())
                    .orElseThrow(() -> invalid("JWT_AUTHENTICATION_REVOKED"));
            if (access.authorizationExpiresAt() != family.getAbsoluteExpiresAt().getEpochSecond()
                    || access.authenticationExpiresAt() != authentication.getExpiresAt().getEpochSecond()
                    || access.refreshGeneration() > family.getRefreshGeneration()) { throw invalid("JWT_FAMILY_FACT_MISMATCH"); }
        }
        return new CurrentFacts(client, family, authentication, resource, version, token, tokenDigest, platformRealm);
    }

    private void requireRefreshContext(IdentitySecurityStateRequest request, VerifiedAccess proof, CurrentFacts facts) {
        if (!facts.client().isBrowserBound() || facts.authentication() == null
                || request.getRefreshTokenDigest() == null || !request.getRefreshTokenDigest().matches("[0-9a-f]{64}")
                || request.getBrowserBindingDigest() == null || !request.getBrowserBindingDigest().matches("[0-9a-f]{64}")
                || !Objects.equals(request.getBrowserBindingDigest(), facts.authorization().getClientBrowserBindingDigest())
                || refreshGeneration(proof) != facts.authorization().getRefreshGeneration()) {
            throw invalid("JWT_REFRESH_CONTEXT_NOT_BOUND");
        }
        tokens.findByTokenDigest(proof.realm(), request.getRefreshTokenDigest())
                .filter(value -> value.getTokenType() == OAuthTokenTypeEnum.REFRESH && value.getConsumedAt() == null
                        && value.getRevokedAt() == null && value.getExpiresAt().isAfter(clock.instant())
                        && Objects.equals(value.getAuthorizationPk(), facts.authorization().getId())
                        && value.getRefreshGeneration() != null && value.getRefreshGeneration() == facts.authorization().getRefreshGeneration())
                .orElseThrow(() -> invalid("JWT_REFRESH_GENERATION_NOT_CURRENT"));
    }

    private void generation(TrustedRealmBO realm, OAuthSecurityTargetEnum target, String key, long expected) {
        securityStates.findByTarget(realm, target, key).filter(value -> value.isEnabled() && value.getGeneration() == expected)
                .orElseThrow(() -> invalid("JWT_SECURITY_VERSION_STALE"));
    }

    private static OAuthSecurityVersionBO version(VerifiedAccess proof, boolean user) {
        Object raw = proof.claims().getClaim("security_version");
        if (!(raw instanceof Map<?, ?> fields) || fields.size() != (user ? 3 : 2)
                || !fields.containsKey("realm") || !fields.containsKey("client") || user != fields.containsKey("subject")) {
            throw invalid("JWT_SECURITY_VERSION_INVALID");
        }
        return OAuthSecurityVersionBO.builder().realm(integer(fields.get("realm"))).client(integer(fields.get("client")))
                .subject(user ? integer(fields.get("subject")) : null).build();
    }

    private static Set<String> scopes(VerifiedAccess proof) {
        String value = proof.text("scope");
        TreeSet<String> scopes = new TreeSet<>(Arrays.asList(value.split(" ", -1)));
        if (scopes.isEmpty() || scopes.size() > 64 || scopes.stream().anyMatch(scope -> !scope.matches("[A-Za-z0-9:._-]{1,128}"))) {
            throw invalid("JWT_SCOPE_INVALID");
        }
        return Set.copyOf(scopes);
    }

    private static long refreshGeneration(VerifiedAccess proof) {
        String value = proof.text("refresh_generation");
        if (!value.matches("0|[1-9][0-9]{0,18}")) { throw invalid("JWT_REFRESH_GENERATION_INVALID"); }
        try { return Long.parseLong(value); }
        catch (NumberFormatException overflow) { throw invalid("JWT_REFRESH_GENERATION_INVALID"); }
    }

    private static long number(VerifiedAccess proof, String claim) { return integer(proof.claims().getClaim(claim)); }
    private static long integer(Object raw) {
        if (!(raw instanceof Number number) || number.longValue() < 0 || number.doubleValue() != (double) number.longValue()) {
            throw invalid("JWT_NUMBER_INVALID");
        }
        return number.longValue();
    }
    private static String tenant(TrustedRealmBO realm) { return realm.getBusinessTenantId() == null ? null : realm.getBusinessTenantId().toString(); }
    private static OAuth2AuthenticationException invalid(String reason) { return new OAuth2AuthenticationException(new OAuth2Error("invalid_token", reason, null)); }
    private static AccessDeniedException denied(String reason) { return new AccessDeniedException(reason); }

    public record Caller(ServiceIdentityPrincipal principal, TrustedRealmBO realm, long clientPk, URI sourceResource,
                         Long realmGeneration, Long clientGeneration, Long authorizationId, String tokenDigest,
                         Instant tokenRetainUntil, String signingKeyId) {
        public Caller(ServiceIdentityPrincipal principal, TrustedRealmBO realm, long clientPk, URI sourceResource) {
            this(principal, realm, clientPk, sourceResource, null, null, null, null, null, null);
        }
        @Override public String toString() { return "OAuthAuthorityService.Caller[redacted]"; }
    }
    private record CurrentAccessFacts(TrustedRealmBO realm, boolean user, String subject, long clientPk, String clientId,
            long authorizationId, List<String> audiences, String tokenJti, String keyId, Set<String> scopes,
            OAuthSecurityVersionBO version, String acr, long authenticationTime, long authenticationExpiresAt,
            long authorizationExpiresAt, long refreshGeneration, long resourceVersion) {
        @Override public String toString() { return "CurrentAccessFacts[redacted]"; }
    }
    private record CurrentServiceEvidence(ExecutionGrantEnvelope.ServiceBinding binding, long realmGeneration,
            long clientGeneration, long authorizationId, String tokenDigest, String tokenJti, Instant tokenRetainUntil,
            String signingKeyId) {
        @Override public String toString() { return "CurrentServiceEvidence[redacted]"; }
    }
    private record CurrentFacts(OAuthClientBO client, OAuthAuthorizationBO authorization, OAuthAuthenticationBO authentication,
            OAuthResourceBO resource, OAuthSecurityVersionBO version, OAuthTokenBO token, String tokenDigest,
            TrustedRealmBO platformRealm) {
        @Override public String toString() { return "CurrentFacts[redacted]"; }
    }
    record ExecutionUserCurrent(String issuer, long tenantId, String subject, String resource, Set<String> scopes, Instant validUntil) {
        @Override public String toString() { return "ExecutionUserCurrent[redacted]"; }
    }
    record ExecutionServiceCurrent(String issuer, long tenantId, String subject, String resource,
                                   String sourceResource, Set<String> scopes, Instant validUntil) {
        @Override public String toString() { return "ExecutionServiceCurrent[redacted]"; }
    }
}

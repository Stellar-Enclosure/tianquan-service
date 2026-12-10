package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import lombok.AccessLevel;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.security.AccessTokenVerification;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpJwtVerifier;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TenantIssuerAuthenticationManagerComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedPrincipalConverter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.impl.DatabaseOAuthRevocationReader;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;
import java.net.URI;
import java.time.Clock;
import java.util.Map;
import java.util.stream.Collectors;

/** Re-verifies the original USER token for the resource selected by a trusted SERVICE tuple. */
@RequiredArgsConstructor(access = AccessLevel.PACKAGE)
@Slf4j
public class PermissionRuntimeProofService {
    private final PermissionRuntimeProperties properties;
    private final Map<URI, IdpJwtVerifier> verifiers;
    private final Clock clock;
    private volatile TenantScopeResolver tenantScopeResolver;

    public record ResolvedTenantBinding(
            top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogScope scope,
            String producerVersion, String artifactDigest, String policyDigest, String manifestDigest) { }

    @FunctionalInterface
    public interface TenantScopeResolver {
        java.util.Optional<ResolvedTenantBinding> resolve(
                String tenantId, PermissionRuntimeProperties.Binding template);
    }

    public void setTenantScopeResolver(TenantScopeResolver tenantScopeResolver) {
        this.tenantScopeResolver = tenantScopeResolver;
    }

    static PermissionRuntimeProofService createConfigured(PermissionRuntimeProperties properties, Clock clock,
            TenantIssuerAuthenticationManagerComponent issuers, TrustedIssuerRegistry registry,
            IdentityAuthorityClientResolver authority, VerifiedPrincipalConverter converter,
            IdpObservedVerificationComponent observations, IdpStarterProperties.RevocationCache revocationCache) {
        validateDelegatedRealms(properties, registry);
        var verifiers = properties.bindings().stream().map(PermissionRuntimeProperties.Binding::expectedResource)
                .distinct().collect(Collectors.toUnmodifiableMap(resource -> resource,
                        resource -> IdpJwtVerifier.createDatabaseConfigured(resource, clock, issuers,
                                new DatabaseOAuthRevocationReader(authority, resource, clock, revocationCache.getTtl(),
                                        revocationCache.getMaxSize()), converter, observations)));
        return new PermissionRuntimeProofService(properties, verifiers, clock);
    }

    private static void validateDelegatedRealms(PermissionRuntimeProperties properties, TrustedIssuerRegistry registry) {
        int validated = 0;
        for (var binding : properties.bindings()) {
            if (binding.delegatedUsers().isEmpty()) continue;
            var legacy = requireTrustedTenant(registry, binding.serviceIssuer(), binding.scope().tenantId());
            for (var user : binding.delegatedUsers()) {
                var delegated = requireTrustedTenant(registry, user.issuer(), binding.scope().tenantId());
                if (!legacy.realmKey().equals(delegated.realmKey())) {
                    throw new IllegalArgumentException("runtime delegated USER issuer must share the SERVICE tenant realm");
                }
                validated++;
            }
        }
        if (validated > 0) log.info("Validated {} catalog USER delegations", validated);
    }

    private static TrustedIssuerRegistry.TrustedIssuerVO requireTrustedTenant(TrustedIssuerRegistry registry, URI issuer, String tenantId) {
        return registry.findByIssuer(issuer.toASCIIString()).filter(trust -> trust.realmType() == TrustedIssuerRegistry.RealmType.TENANT
                && tenantId.equals(trust.tenantId())).orElseThrow(() ->
                        new IllegalArgumentException("runtime delegation requires active trust for the configured identity tenant"));
    }

    public VerifiedRequest service(ServiceIdentityPrincipal caller, URI verifiedIssuer, String systemCode, String originalToken) {
        return service(caller, verifiedIssuer, systemCode, originalToken, "service:authorization:snapshot");
    }

    public VerifiedRequest service(ServiceIdentityPrincipal caller, URI verifiedIssuer, String systemCode,
                                   String originalToken, String requiredScope) {
        return verify(policyBinding(caller, verifiedIssuer, systemCode, requiredScope), originalToken);
    }

    public PermissionRuntimeProperties.Binding policyBinding(ServiceIdentityPrincipal caller, URI verifiedIssuer,
                                                              String systemCode, String requiredScope) {
        if (caller == null || caller.scopeContext() != ServiceTokenContext.TENANT || verifiedIssuer == null
                || !caller.expiresAt().isAfter(clock.instant()) || !caller.scopes().contains(requiredScope)) {
            throw new Rbac3RuleViolation("SERVICE_IDENTITY_DENIED");
        }
        var matches = properties.bindings().stream().filter(binding -> binding.serviceIssuer().equals(verifiedIssuer)
                && binding.serviceClientId().equals(caller.clientId()) && binding.serviceAppId().equals(caller.appId())
                && binding.scope().tenantId().equals(caller.tenantId()) && binding.receiverResource().equals(caller.resourceUri())
                && binding.sourceBusinessCode().equals(caller.sourceBizCode())
                && binding.sourceApplicationCode().equals(caller.sourceAppCode())
                && binding.sourceEnvironment().equals(caller.sourceEnvironment())
                && binding.scope().applicationCode().equals(systemCode)).toList();
        if (matches.size() != 1) throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
        return matches.getFirst();
    }

    public VerifiedRequest local(IdentityPrincipal identity, String originalToken) {
        if (identity == null) throw new Rbac3RuleViolation("JWT_INVALID");
        var matches = properties.bindings().stream().filter(binding -> binding.local()
                && binding.scope().tenantId().equals(identity.tenantId())
                && binding.permitsUserAudience(identity.audience())).toList();
        PermissionRuntimeProperties.Binding selected;
        if (matches.size() == 1) {
            selected = matches.getFirst();
        } else if (matches.isEmpty()) {
            var localTemplates = properties.bindings().stream().filter(PermissionRuntimeProperties.Binding::local).toList();
            if (localTemplates.size() != 1) throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
            selected = localTemplates.getFirst();
        } else {
            throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
        }
        VerifiedRequest result = verify(selected, originalToken);
        if (!identity.subject().equals(result.user().subject()) || !identity.tokenId().equals(result.user().tokenId())) {
            throw new Rbac3RuleViolation("IDENTITY_SUBJECT_MISMATCH");
        }
        return result;
    }

    public PermissionRuntimeProperties.Binding localPolicy(ServiceIdentityPrincipal caller, URI verifiedIssuer) {
        if (caller == null || caller.scopeContext() != ServiceTokenContext.TENANT || !caller.expiresAt().isAfter(clock.instant())) {
            throw new Rbac3RuleViolation("SERVICE_IDENTITY_DENIED");
        }
        var matches = properties.bindings().stream().filter(binding -> binding.local()
                && binding.scope().tenantId().equals(caller.tenantId()) && binding.expectedResource().equals(caller.resourceUri())
                && binding.serviceIssuer().equals(verifiedIssuer)).toList();
        if (matches.size() != 1) throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
        return matches.getFirst();
    }

    private VerifiedRequest verify(PermissionRuntimeProperties.Binding binding, String token) {
        if (token == null || token.isBlank() || token.length() > 16_384) throw new Rbac3RuleViolation("JWT_INVALID");
        var verifier = verifiers.get(binding.expectedResource());
        boolean legacyOnly = binding.delegatedUsers().isEmpty();
        var result = legacyOnly ? verifier.verifyUser(token)
                : verifier.verifyBoundUser(token, binding.scope().tenantId(), binding.serviceIssuer(), binding.delegatedUsers());
        boolean multiTenantDynamic = false;
        if (result instanceof AccessTokenVerification.Invalid<?> invalid
                && IdpJwtVerifier.USER_BINDING_MISMATCH.equals(invalid.reasonCode())) {
            result = verifier.verifyMultiTenantHumanUser(token, binding.scope().applicationCode());
            multiTenantDynamic = true;
        }
        if (result instanceof AccessTokenVerification.Valid<IdentityPrincipal> valid) {
            if (!multiTenantDynamic && legacyOnly && (!binding.serviceIssuer().equals(valid.verifiedIssuer())
                    || !binding.scope().tenantId().equals(valid.principal().tenantId())
                    || !valid.principal().audience().contains(binding.expectedResource().toASCIIString()))) {
                throw new Rbac3RuleViolation("IDENTITY_SUBJECT_MISMATCH");
            }
            PermissionRuntimeProperties.Binding effectiveBinding = binding;
            if (multiTenantDynamic && !binding.scope().tenantId().equals(valid.principal().tenantId())) {
                var resolver = this.tenantScopeResolver;
                var dynamicBinding = resolver == null ? java.util.Optional.<ResolvedTenantBinding>empty()
                        : resolver.resolve(valid.principal().tenantId(), binding);
                var target = dynamicBinding.orElseThrow(() -> new Rbac3RuleViolation("APPLICATION_BINDING_DENIED"));
                effectiveBinding = new PermissionRuntimeProperties.Binding(
                        target.scope(), binding.expectedResource(), binding.serviceIssuer(), binding.serviceClientId(),
                        binding.serviceAppId(), binding.sourceBusinessCode(), binding.sourceApplicationCode(),
                        binding.sourceEnvironment(), binding.receiverResource(), binding.producerId(),
                        target.producerVersion(), target.artifactDigest(), target.policyDigest(),
                        target.manifestDigest(), binding.local(), binding.delegatedUsers());
            }
            return new VerifiedRequest(effectiveBinding, valid.verifiedIssuer(), valid.principal());
        }
        if (result instanceof AccessTokenVerification.Unavailable<?>) throw new Rbac3RuleViolation("AUTH_RUNTIME_UNAVAILABLE");
        if (result instanceof AccessTokenVerification.Expired<?>) throw new Rbac3RuleViolation("JWT_EXPIRED");
        if (result instanceof AccessTokenVerification.Invalid<?> invalid
                && IdpJwtVerifier.USER_BINDING_MISMATCH.equals(invalid.reasonCode())) {
            throw new Rbac3RuleViolation("IDENTITY_SUBJECT_MISMATCH");
        }
        throw new Rbac3RuleViolation("JWT_INVALID");
    }

    public record VerifiedRequest(PermissionRuntimeProperties.Binding binding, URI issuer, IdentityPrincipal user) { }
}

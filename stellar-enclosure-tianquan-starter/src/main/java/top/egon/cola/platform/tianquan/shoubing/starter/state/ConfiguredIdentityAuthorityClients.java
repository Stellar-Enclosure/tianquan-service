package top.egon.cola.platform.tianquan.shoubing.starter.state;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext;
import top.egon.cola.platform.tianquan.shoubing.contract.state.IdentityAuthorityScopes;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceOAuth2Client;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpServiceTokenRequest;
import top.egon.cola.platform.tianquan.shoubing.starter.client.IdpTransportBindingRegistry;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressFormats;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;

/** Finite issuer-to-client routing; configuration is validated without acquiring or sharing a USER credential. */
public final class ConfiguredIdentityAuthorityClients implements IdentityAuthorityClientResolver {
    private final Map<AuthorityBinding, IdentityAuthorityClient> clients;
    private final URI defaultResource;
    private final IdentityAuthorityClient multiTenantHumanFallback;

    public ConfiguredIdentityAuthorityClients(IdentityAuthorityProperties properties, IdpStarterProperties starter,
            TrustedIssuerRegistry issuers, IdpServiceOAuth2Client serviceOAuth, ObjectMapper mapper) {
        this(properties, starter, issuers, serviceOAuth, mapper, IdpTransportBindingRegistry.empty());
    }

    public ConfiguredIdentityAuthorityClients(IdentityAuthorityProperties properties, IdpStarterProperties starter,
            TrustedIssuerRegistry issuers, IdpServiceOAuth2Client serviceOAuth, ObjectMapper mapper,
            IdpTransportBindingRegistry bindings) {
        Objects.requireNonNull(properties, "properties");
        Objects.requireNonNull(serviceOAuth, "serviceOAuth");
        var transport = HttpIdentityAuthorityClient.boundedTransport(properties.getTimeout());
        this.defaultResource = Objects.requireNonNull(starter.getResourceUri(), "resourceUri");
        var configured = properties.getBindings();
        if (configured == null || configured.isEmpty() || configured.size() > 4096) {
            throw new IllegalStateException("IDENTITY_AUTHORITY_BINDINGS_REQUIRED");
        }
        Map<AuthorityBinding, IdentityAuthorityClient> values = new LinkedHashMap<>();
        final IdentityAuthorityClient[] platformFallback = new IdentityAuthorityClient[1];
        final IdentityAuthorityClient[] tenantFallback = new IdentityAuthorityClient[1];
        configured.forEach((name, binding) -> {
            if (name == null || !name.matches("[A-Za-z0-9._-]{1,128}") || binding == null || binding.getIssuer() == null) {
                throw new IllegalStateException("IDENTITY_AUTHORITY_BINDING_INVALID");
            }
            var trusted = issuers.findByIssuer(binding.getIssuer().toASCIIString())
                    .orElseThrow(() -> new IllegalStateException("IDENTITY_AUTHORITY_ISSUER_UNTRUSTED"));
            var context = trusted.realmType() == TrustedIssuerRegistry.RealmType.TENANT
                    ? ServiceTokenContext.TENANT : ServiceTokenContext.PLATFORM;
            if (binding.getContext() != context || !Objects.equals(binding.getTenantId(), trusted.tenantId())
                    || binding.getScopes() == null || !binding.getScopes().containsAll(Set.of(
                            IdentityAuthorityScopes.STATE_RESOLVE, IdentityAuthorityScopes.AUDIT_APPEND))) {
                throw new IllegalStateException("IDENTITY_AUTHORITY_CONTEXT_INVALID");
            }
            URI sourceResource = binding.getSourceResource() == null ? defaultResource : binding.getSourceResource();
            requireResource(sourceResource, "IDENTITY_AUTHORITY_SOURCE_RESOURCE_INVALID");
            if (TenantIngressFormats.humanIssuer(trusted.issuer())) {
                throw new IllegalStateException("IDENTITY_AUTHORITY_SERVICE_ISSUER_REQUIRED");
            }
            var delegation = delegation(binding, trusted, issuers);
            URI targetIssuer = delegation == null ? binding.getIssuer() : delegation.targetIssuer();
            URI targetResource = delegation == null ? sourceResource : delegation.targetResource();
            var request = new IdpServiceTokenRequest(binding.getRegistrationId(), starter.getServiceClient().getAppId(),
                    binding.getAudience(), binding.getContext(), binding.getTenantId(), Set.copyOf(binding.getScopes()));
            var key = serviceOAuth.authorizationKey(request);
            var httpClient = new HttpIdentityAuthorityClient(properties.getBaseUri(), transport, mapper, serviceOAuth, request,
                    bindings, binding.getTransportBindings(), properties.getTimeout(), delegation);
            if (!binding.getIssuer().toASCIIString().equals(key.issuer()) || values.putIfAbsent(new AuthorityBinding(targetIssuer, targetResource),
                    httpClient) != null) {
                throw new IllegalStateException("IDENTITY_AUTHORITY_REGISTRATION_INVALID");
            }
            if (delegation == null && defaultResource.equals(sourceResource)) {
                if (binding.getContext() == ServiceTokenContext.PLATFORM && platformFallback[0] == null) {
                    platformFallback[0] = httpClient;
                } else if (binding.getContext() == ServiceTokenContext.TENANT && tenantFallback[0] == null) {
                    tenantFallback[0] = httpClient;
                }
            }
        });
        if (issuers.activeIssuers().stream().anyMatch(issuer -> TenantIngressFormats.humanIssuer(issuer.issuer())
                ? values.keySet().stream().noneMatch(binding -> binding.issuer().equals(issuer.issuer()))
                : !values.containsKey(new AuthorityBinding(issuer.issuer(), defaultResource)))) {
            throw new IllegalStateException("IDENTITY_AUTHORITY_BINDING_INCOMPLETE");
        }
        this.clients = Map.copyOf(values);
        this.multiTenantHumanFallback = platformFallback[0] != null ? platformFallback[0] : tenantFallback[0];
    }

    private static HttpIdentityAuthorityClient.DelegationVO delegation(IdentityAuthorityProperties.Binding binding,
            TrustedIssuerRegistry.TrustedIssuerVO source, TrustedIssuerRegistry issuers) {
        if (binding.getTargetIssuer() == null && binding.getTargetResource() == null && binding.getTargetClientId() == null) {
            return null;
        }
        URI targetIssuer = binding.getTargetIssuer();
        String clientId = binding.getTargetClientId();
        if (!TenantIngressFormats.humanIssuer(targetIssuer) || binding.getSourceResource() == null
                || clientId == null || !clientId.matches("[A-Za-z0-9._:@-]{1,128}")
                || source.realmType() != TrustedIssuerRegistry.RealmType.TENANT) {
            throw new IllegalStateException("IDENTITY_AUTHORITY_HUMAN_DELEGATION_INVALID");
        }
        var target = issuers.findByIssuer(targetIssuer.toASCIIString())
                .orElseThrow(() -> new IllegalStateException("IDENTITY_AUTHORITY_ISSUER_UNTRUSTED"));
        if (target.realmType() != source.realmType() || !target.realmKey().equals(source.realmKey())
                || !Objects.equals(target.tenantId(), source.tenantId())) {
            throw new IllegalStateException("IDENTITY_AUTHORITY_HUMAN_DELEGATION_REALM_MISMATCH");
        }
        URI targetResource = binding.getTargetResource();
        requireResource(targetResource, "IDENTITY_AUTHORITY_TARGET_RESOURCE_INVALID");
        if (!"https".equals(targetResource.getScheme()) || targetResource.getHost() == null
                || targetResource.getRawQuery() != null) {
            throw new IllegalStateException("IDENTITY_AUTHORITY_HUMAN_DELEGATION_INVALID");
        }
        return new HttpIdentityAuthorityClient.DelegationVO(source.issuer(), targetIssuer, targetResource, clientId);
    }

    private static void requireResource(URI resource, String error) {
        if (resource == null || !resource.isAbsolute() || !resource.equals(resource.normalize())
                || resource.getFragment() != null || resource.getUserInfo() != null || resource.toASCIIString().length() > 2048) {
            throw new IllegalStateException(error);
        }
    }

    @Override
    public IdentityAuthorityClient forIssuer(URI verifiedIssuer) {
        return forResource(verifiedIssuer, defaultResource);
    }

    @Override
    public IdentityAuthorityClient forResource(URI verifiedIssuer, URI expectedResource) {
        var client = clients.get(new AuthorityBinding(Objects.requireNonNull(verifiedIssuer, "verifiedIssuer"),
                Objects.requireNonNull(expectedResource, "expectedResource")));
        if (client == null && TenantIngressFormats.humanIssuer(verifiedIssuer) && multiTenantHumanFallback != null) {
            return multiTenantHumanFallback;
        }
        if (client == null) { throw new IllegalStateException("IDENTITY_AUTHORITY_RESOURCE_UNBOUND"); }
        return client;
    }
    private record AuthorityBinding(URI issuer, URI resource) { }
}

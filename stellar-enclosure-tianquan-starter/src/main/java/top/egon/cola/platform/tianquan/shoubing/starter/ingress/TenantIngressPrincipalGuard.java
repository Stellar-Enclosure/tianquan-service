package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import java.net.URI;
import java.util.Objects;
import java.util.Set;

/** Compares verifier-owned facts to the exact request-pinned app binding. */
public final class TenantIngressPrincipalGuard {
    private TenantIngressPrincipalGuard() { }

    public static boolean allows(TenantIngressRequestContextVO context, String tenantId, URI issuer,
            Set<String> audiences) {
        return matchingBinding(context, tenantId, issuer, audiences) != null;
    }

    public static boolean allows(TenantIngressRequestContextVO context, String tenantId, URI issuer,
            Set<String> audiences, String clientId) {
        TenantIngressIssuerBindingVO binding = matchingBinding(context, tenantId, issuer, audiences);
        return binding != null && binding.clientId().equals(clientId);
    }

    private static TenantIngressIssuerBindingVO matchingBinding(TenantIngressRequestContextVO context, String tenantId,
            URI issuer, Set<String> audiences) {
        if (context == null || issuer == null || !Objects.equals(context.identityTenantId(), tenantId)
                || context.routeKind() != TenantIngressRouteKindEnum.BUSINESS) {
            return null;
        }
        return context.snapshot().issuerBinding(context.appCode())
                .filter(binding -> binding.issuer().toASCIIString().equals(issuer.toASCIIString()))
                .filter(binding -> Set.of(binding.audience().toASCIIString()).equals(audiences))
                .orElse(null);
    }
}

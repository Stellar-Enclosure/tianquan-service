package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal.PortalDirectoryFactsRepository.Facts;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRouteKindEnum;

@Slf4j
@Service("portalDirectoryService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@ConditionalOnProperty(prefix = "egon.tianquan-jianshen.portal-directory", name = "enabled", havingValue = "true")
public class PortalDirectoryService {
    private final PortalDirectoryProperties properties;
    private final PortalDirectoryFactsRepository facts;
    private final PortalDirectoryCatalog catalog;

    public PortalDirectoryView current(IdentityPrincipal identity) {
        if (identity == null || !properties.tenantId().equals(identity.tenantId())
                || !identity.audience().equals(Set.of(properties.resource().toASCIIString()))) {
            throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
        }
        return current(identity, properties.applicationCodes());
    }

    /** Uses the request-pinned binding after the Portal bearer chain has verified the credential. */
    public PortalDirectoryView current(IdentityPrincipal identity, TenantIngressRequestContextVO ingress) {
        var binding = ingress == null ? null : ingress.snapshot().issuerBinding("portal").orElse(null);
        if (identity == null || ingress == null || binding == null || !"portal".equals(ingress.appCode())
                || ingress.routeKind() != TenantIngressRouteKindEnum.BUSINESS
                || !ingress.identityTenantId().equals(identity.tenantId())
                || !identity.audience().equals(Set.of(binding.audience().toASCIIString()))) {
            throw new Rbac3RuleViolation("APPLICATION_BINDING_DENIED");
        }
        List<String> applications = properties.applicationCodes().stream()
                .filter(code -> {
                    var app = ingress.snapshot().apps().get(code);
                    if (app != null) {
                        return app.enabled() && ingress.snapshot().issuerBinding(code).isPresent();
                    }
                    return "yaoguang".equals(code) || "tianji".equals(code) || "tianxuan".equals(code);
                }).toList();
        return current(identity, applications);
    }

    private PortalDirectoryView current(IdentityPrincipal identity, List<String> applications) {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new Rbac3RuleViolation("AUTH_RUNTIME_DIRECTORY_TRANSACTION_ACTIVE");
        }

        Facts before = facts.read(identity.tenantId(), identity.subject(), identity.expiresAt(), applications);
        Instant expiry = earliest(before.observedAt().plus(PortalDirectoryCatalog.DIRECTORY_TTL), identity.expiresAt());
        if (before.candidates().isEmpty()) {
            return view(identity, applications, Set.of(), expiry);
        }

        // Tianshu can call Jianshen's policy endpoint. The first read is committed before that call.
        var confirmed = catalog.confirm(identity.tenantId(), before.candidates());
        Set<String> allowed = confirmed.applicationCodes();
        Facts after = facts.recheck(identity.tenantId(), identity.subject(), identity.expiresAt(),
                applications, before);
        if (!before.subject().equals(after.subject()) || !before.candidates().equals(after.candidates())) {
            throw new Rbac3RuleViolation("AUTH_RUNTIME_VERSION_CONFLICT");
        }
        for (var candidate : before.candidates()) {
            if (allowed.contains(candidate.applicationCode()) && candidate.validUntil() != null) {
                expiry = earliest(expiry, candidate.validUntil());
            }
        }
        if (!expiry.isAfter(after.observedAt())) {
            throw new Rbac3RuleViolation("AUTH_RUNTIME_DIRECTORY_EXPIRED");
        }
        return view(identity, applications, allowed, expiry);
    }

    private PortalDirectoryView view(IdentityPrincipal identity, List<String> candidates, Set<String> allowed, Instant expiry) {
        var applications = candidates.stream().filter(allowed::contains)
                .map(PortalDirectoryView.Application::new).toList();
        return new PortalDirectoryView(identity.tenantId(), identity.subject(), applications, expiry.toString());
    }

    private static Instant earliest(Instant left, Instant right) {
        return left.isBefore(right) ? left : right;
    }
}

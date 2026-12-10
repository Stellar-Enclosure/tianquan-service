package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import java.time.Clock;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Primary;
import top.egon.cola.platform.tianquan.jianshen.starter.client.Rbac3AuthorizationClient;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.autoconfigure.IdpStarterProperties;
import top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TenantIssuerAuthenticationManagerComponent;
import top.egon.cola.platform.tianquan.shoubing.starter.security.TrustedIssuerRegistry;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedPrincipalConverter;
import top.egon.cola.platform.tianquan.shoubing.starter.security.VerifiedUserTokenCarrier;
import top.egon.cola.platform.tianquan.shoubing.starter.state.IdentityAuthorityClientResolver;

@Configuration(value = "permissionRuntimeConfiguration", proxyBeanMethods = false)
@EnableConfigurationProperties(PermissionRuntimeProperties.class)
@lombok.extern.slf4j.Slf4j
public class PermissionRuntimeConfiguration {
    @Bean("permissionRuntimeProofService")
    PermissionRuntimeProofService permissionRuntimeProofService(PermissionRuntimeProperties properties,
            @Qualifier("idpClock") Clock clock,
            @Qualifier("idpStarterProperties") IdpStarterProperties idpProperties,
            @Qualifier("tenantIssuerAuthenticationManagerComponent") TenantIssuerAuthenticationManagerComponent issuers,
            @Qualifier("trustedIssuerRegistry") TrustedIssuerRegistry registry,
            @Qualifier("identityAuthorityClientResolver") IdentityAuthorityClientResolver authority,
            @Qualifier("verifiedPrincipalConverter") VerifiedPrincipalConverter converter,
            @Qualifier("idpObservedVerificationComponent") IdpObservedVerificationComponent observations,
            @Qualifier("entityManagerFactory") org.springframework.beans.factory.ObjectProvider<jakarta.persistence.EntityManagerFactory> emfProvider) {
        var service = PermissionRuntimeProofService.createConfigured(properties, clock, issuers, registry, authority, converter,
                observations, idpProperties.getRevocationCache());
        var emf = emfProvider.getIfAvailable();
        if (emf != null) {
            service.setTenantScopeResolver((tenantId, template) -> {
                jakarta.persistence.EntityManager em = null;
                try {
                    em = emf.createEntityManager();
                    @SuppressWarnings("unchecked")
                    java.util.List<Object[]> rows = em.createNativeQuery("""
                            select s.id, s.tenant_id, s.business_code, s.application_code, s.namespace_code, s.environment,
                                   ap.producer_version, q.artifact_digest, ap.policy_digest, ap.manifest_digest
                              from rbac3_catalog_scope s
                              join rbac3_catalog_active_pointer p on p.catalog_scope_id = s.id
                              join rbac3_catalog_activation_producer ap on ap.catalog_scope_id = p.catalog_scope_id
                                   and ap.activation_version = p.activation_version
                              join rbac3_catalog_deployment_qualification q on q.catalog_scope_id = ap.catalog_scope_id
                                   and q.id = ap.qualification_id
                             where s.tenant_id = :tenant and s.business_code = :biz and s.application_code = :app
                               and s.namespace_code = :ns and s.environment = :env and ap.producer_id = :producer
                            """)
                            .setParameter("tenant", Long.parseLong(tenantId))
                            .setParameter("biz", template.scope().businessCode())
                            .setParameter("app", template.scope().applicationCode())
                            .setParameter("ns", template.scope().namespaceCode())
                            .setParameter("env", template.scope().environment())
                            .setParameter("producer", template.producerId())
                            .getResultList();
                    if (rows.size() != 1) {
                        return java.util.Optional.empty();
                    }
                    Object[] row = rows.getFirst();
                    var scope = new top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogScope(
                            String.valueOf(row[0]), String.valueOf(row[1]), String.valueOf(row[2]),
                            String.valueOf(row[3]), String.valueOf(row[4]), String.valueOf(row[5]));
                    return java.util.Optional.of(new PermissionRuntimeProofService.ResolvedTenantBinding(
                            scope, String.valueOf(row[6]), String.valueOf(row[7]).trim(),
                            String.valueOf(row[8]).trim(), String.valueOf(row[9]).trim()));
                } catch (RuntimeException failure) {
                    log.warn("Dynamic tenant scope lookup failed for tenant={} app={} producer={}: {}",
                            tenantId, template.scope().applicationCode(), template.producerId(), failure.getMessage());
                    return java.util.Optional.empty();
                } finally {
                    if (em != null && em.isOpen()) {
                        em.close();
                    }
                }
            });
        }
        return service;
    }

    /** The authority reads its own SQL state; it never recursively calls its authenticated HTTP endpoint. */
    @Bean("localCatalogAuthorizationClient")
    @Primary
    Rbac3AuthorizationClient localCatalogAuthorizationClient(@Lazy PermissionRuntimeProofService proofs,
                                                            @Lazy PermissionRuntimeSnapshotRepository snapshots) {
        return new Rbac3AuthorizationClient() {
            @Override public top.egon.cola.platform.tianquan.jianshen.contract.authorization.ServicePolicySnapshot fetchPolicy(
                    String systemCode, top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal caller) {
                var authentication = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
                if (!(authentication instanceof top.egon.cola.platform.tianquan.shoubing.starter.security.IdpAuthenticationToken token)
                        || token.getPrincipal() != caller) throw new AuthorizationDeniedException("SERVICE_IDENTITY_DENIED");
                try {
                    var binding = proofs.localPolicy(caller, token.verifiedIssuer());
                    if (!matchesLocalSystemCode(binding.scope().applicationCode(), systemCode)) throw new AuthorizationDeniedException("APPLICATION_BINDING_DENIED");
                    return snapshots.policy(binding, caller.expiresAt());
                }
                catch (RuntimeException failed) { throw translate(failed); }
            }
            @Override public SystemAuthorizationSnapshot fetch(String systemCode, IdentityPrincipal identity) {
                return fetch(systemCode, identity, VerifiedUserTokenCarrier.current());
            }
            @Override public SystemAuthorizationSnapshot fetch(String systemCode, IdentityPrincipal identity, String rawToken) {
                return read(systemCode, identity, rawToken, false);
            }
            @Override public SystemAuthorizationSnapshot fetchFresh(String systemCode, IdentityPrincipal identity, String rawToken) {
                return read(systemCode, identity, rawToken, true);
            }
            private SystemAuthorizationSnapshot read(String systemCode, IdentityPrincipal identity, String rawToken, boolean fresh) {
                try {
                    var proof = proofs.local(identity, rawToken);
                    if (!matchesLocalSystemCode(proof.binding().scope().applicationCode(), systemCode)) {
                        throw new AuthorizationDeniedException("APPLICATION_BINDING_DENIED");
                    }
                    var snapshot = fresh ? snapshots.currentFresh(proof) : snapshots.current(proof);
                    if (!systemCode.equals(snapshot.systemCode()) && snapshot.permissionSnapshot() != null) {
                        var ps = snapshot.permissionSnapshot();
                        var oldScope = ps.catalogScope();
                        var alignedScope = new top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogScope(
                                oldScope.catalogScopeId(), oldScope.tenantId(), oldScope.businessCode(),
                                systemCode, oldScope.namespaceCode(), oldScope.environment());
                        var oldArc = ps.activeRoleContext();
                        var alignedArc = new top.egon.cola.platform.tianquan.jianshen.contract.permission.EffectivePermissionSnapshot.ActiveRoleContext(
                                systemCode, oldArc.rootRoleIds(), oldArc.effectiveRoleIds());
                        var alignedPs = new top.egon.cola.platform.tianquan.jianshen.contract.permission.EffectivePermissionSnapshot(
                                ps.issuer(), ps.subject(), alignedScope, ps.catalogVersion(), ps.authVersion(),
                                ps.policyVersion(), alignedArc, ps.permissionCodes(), ps.snapshotExpiresAt());
                        return new SystemAuthorizationSnapshot(
                                snapshot.tenantId(), snapshot.identitySub(), snapshot.rbac3UserId(), systemCode,
                                snapshot.authVersion(), snapshot.policyVersion(), snapshot.activeRoleIds(),
                                snapshot.activeRoles(), snapshot.landingRouteCode(), snapshot.permissions(),
                                snapshot.resourceCodes(), snapshot.dataScopes(), snapshot.fieldPolicies(),
                                snapshot.checksum(), snapshot.generatedAt(), snapshot.expiresAt(),
                                alignedPs, snapshot.policyBinding());
                    }
                    return snapshot;
                } catch (RuntimeException failed) { throw translate(failed); }
            }
        };
    }

    private static boolean matchesLocalSystemCode(String bindingAppCode, String systemCode) {
        return bindingAppCode.equals(systemCode)
                || ("tianquan-jianshen".equals(bindingAppCode) && "tianquan-shoubing".equals(systemCode));
    }

    private static RuntimeException translate(RuntimeException failure) {
        if (failure instanceof Rbac3AuthorizationClient.AuthorizationDeniedException
                || failure instanceof Rbac3AuthorizationClient.AuthorizationUnavailableException) return failure;
        if (failure instanceof top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation violation) {
            String code = violation.reasonCode();
            if (!code.startsWith("AUTH_RUNTIME_") && !code.startsWith("AUTH_SNAPSHOT_")
                    && !java.util.Set.of("AUTH_PROPAGATION_PENDING", "AUTH_VERSION_MISMATCH", "POLICY_VERSION_MISMATCH").contains(code)) {
                var denied = new Rbac3AuthorizationClient.AuthorizationDeniedException(code);
                if ("AUTH_DEPLOYMENT_BINDING_MISMATCH".equals(code)
                        && violation.getCause() instanceof top.egon.cola.platform.tianquan.jianshen.starter.permission.RuntimeBindingMismatchEvidence) {
                    denied.initCause(violation);
                }
                return denied;
            }
        }
        return new Rbac3AuthorizationClient.AuthorizationUnavailableException("AUTH_RUNTIME_UNAVAILABLE", failure);
    }
}

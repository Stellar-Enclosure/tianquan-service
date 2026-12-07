package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import top.egon.cola.platform.tianquan.jianshen.admin.audit.service.AuditQueryService;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.rolepermission.domain.dto.ReplaceRolePermissionsRequestDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.grant.rolepermission.repository.RolePermissionGrantRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionProperties.ApplicationTemplateVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionProperties.EnvironmentBindingVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionReceiptVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionReceiptVO.ApplicationResultVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.repository.AuthorizationProvisionRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.repository.AuthorizationProvisionRepository.OriginRolePolicyVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.domain.vo.AuthorizationEventVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.repository.AuthorizationEventPublisher;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.state.repository.TenantAuthorizationStateRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.role.domain.dto.CreateRoleCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.role.repository.RoleControlRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.registration.catalog.repository.PermissionCatalogScopeRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.registration.catalog.repository.PermissionCatalogScopeRepository.ScopeState;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Slf4j
@Service("authorizationProvisionService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class AuthorizationProvisionService {

    private static final String ACTOR = AuthorizationProvisionRepository.ACTOR;
    private static final String ROLE_CODE = "TENANT_INGRESS_INITIAL_ADMIN";
    private static final String ROLE_TYPE_CODE = "PUBLIC";
    private static final String ROLE_RISK_CODE = "LOW";

    private final AuthorizationProvisionRepository repository;
    @Qualifier("auditQueryService")
    private final AuditQueryService audit;
    private final AuthorizationIdentityProofClient identity;
    private final PermissionCatalogScopeRepository scopes;
    @Qualifier("jpaRoleRepository")
    private final RoleControlRepository roles;
    private final RolePermissionGrantRepository grants;
    @Qualifier("jpaTenantAuthorizationStateRepository")
    private final TenantAuthorizationStateRepository policy;
    @Qualifier("authorizationEventPort")
    private final AuthorizationEventPublisher events;
    @Qualifier("jpaDatabaseClock")
    private final DatabaseClock clock;

    @Transactional
    public AuthorizationProvisionReceiptVO execute(AuthorizationProvisionCommandDTO command,
                                                   EnvironmentBindingVO binding, String caller) {
        var original = repository.lockAndReadOriginal(command);
        if (original.isPresent()) return original.get();

        requirePolicyProfile(command, binding);
        var proof = identity.verify(command, binding.authority());
        Instant now = clock.transactionNow();
        String origin = proof.originChangeId();
        boolean create = AuthorizationProvisionCommandDTO.CREATE.equals(command.mode());
        Map<String, String> initialized = Map.of();
        if (create) {
            var originalPolicy = repository.lockAndReadOriginRolePolicy(command.identityTenantId(), origin);
            requireCompatibleOrigin(command, binding, originalPolicy);
            initialized = initialize(command, binding, originalPolicy.initializedApplications(), proof.adminSubject(), now);
        }
        var receipt = AuthorizationProvisionReceiptVO.completed(command, !initialized.isEmpty(),
                applicationResults(command, binding, create, initialized.keySet()));
        audit.record(repository.receiptAuditCommand(command, receipt, origin, initialized, now, caller));
        repository.flushReceipt();
        log.debug("Recorded tenant ingress authorization outcome {} for work order {}", receipt.outcome(), command.changeId());
        return receipt;
    }

    private static void requirePolicyProfile(AuthorizationProvisionCommandDTO command, EnvironmentBindingVO binding) {
        if (!command.versionedPolicy()) {
            if (AuthorizationProvisionCommandDTO.CREATE.equals(command.mode())
                    && command.applications().stream().anyMatch(binding.skipDefaultRole()::contains)) {
                throw policyConflict();
            }
            return;
        }
        final String actual;
        try {
            actual = binding.policyProfileDigest(command);
        } catch (IllegalArgumentException invalidProfile) {
            throw policyConflict();
        }
        if (!actual.equals(command.policyProfileDigest())) throw policyConflict();
    }

    private static void requireCompatibleOrigin(AuthorizationProvisionCommandDTO command, EnvironmentBindingVO binding,
            OriginRolePolicyVO original) {
        if (original.profileDigest() != null && !original.profileDigest().equals(command.policyProfileDigest())
                || command.applications().stream().filter(binding.skipDefaultRole()::contains)
                        .anyMatch(original.initializedApplications()::contains)) {
            throw policyConflict();
        }
    }

    private static List<ApplicationResultVO> applicationResults(AuthorizationProvisionCommandDTO command,
            EnvironmentBindingVO binding, boolean create, Set<String> initialized) {
        if (!command.versionedPolicy()) return null;
        return command.sortedApplications().stream().map(application -> {
            String decision = AuthorizationProvisionReceiptVO.PRESERVED;
            if (create) {
                if (binding.skipDefaultRole().contains(application)) {
                    decision = AuthorizationProvisionReceiptVO.SKIP_DEFAULT_ROLE;
                } else {
                    decision = initialized.contains(application) ? AuthorizationProvisionReceiptVO.INITIALIZED
                            : AuthorizationProvisionReceiptVO.ALREADY_INITIALIZED;
                }
            }
            return new ApplicationResultVO(application, decision);
        }).toList();
    }

    private Map<String, String> initialize(AuthorizationProvisionCommandDTO command, EnvironmentBindingVO binding,
            Set<String> existing, String subject, Instant now) {
        var applications = command.sortedApplications().stream()
                .filter(app -> !existing.contains(app) && !binding.skipDefaultRole().contains(app))
                .map(app -> inspect(command, binding, app)).toList();
        if (applications.isEmpty()) return Map.of();

        long tenant = Long.parseLong(command.identityTenantId());
        policy.requireForUpdate(tenant);
        UserPO member = repository.requireOrCreateMember(tenant, subject, now);
        Map<String, String> initialized = new LinkedHashMap<>();
        for (var application : applications) {
            install(command, member, application, now);
            initialized.put(application.code(), Long.toString(application.template().version()));
        }
        return Map.copyOf(initialized);
    }

    private ApplicationAuthorizationVO inspect(AuthorizationProvisionCommandDTO command, EnvironmentBindingVO binding, String app) {
        var template = binding.templates().get(app);
        if (template == null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_TEMPLATE_NOT_CONFIGURED");
        }
        try {
            var scope = scopes.lockTargetScope(command.identityTenantId(), template.businessCode(), app,
                    template.namespaceCode(), command.environment());
            if (scope.activeRevision() != template.expectedActiveRevision() || !scopes.hasQualifiedActiveCatalog(scope)) {
                throw catalogNotReady();
            }
            grants.requireActiveProvisioningCodes(scope.scope(), template.permissionCodes());
            return new ApplicationAuthorizationVO(app, template, scope);
        } catch (Rbac3RuleViolation invalidCatalog) {
            throw catalogNotReady();
        }
    }

    private void install(AuthorizationProvisionCommandDTO command, UserPO member, ApplicationAuthorizationVO application, Instant now) {
        var target = application.scope().scope();
        long applicationId = application.scope().applicationId();
        repository.ensureApplicationAccess(member, applicationId, command.changeId(), now);
        var role = roles.create(new CreateRoleCommandDTO(command.identityTenantId(), Long.toString(applicationId),
                ROLE_CODE, application.template().roleName(), ROLE_TYPE_CODE, ROLE_RISK_CODE,
                false, null, 0, null, ACTOR), now);
        long roleId = Long.parseLong(role.resourceId());
        var mutation = grants.replace(application.scope(), roleId, new ReplaceRolePermissionsRequestDTO(
                target, application.template().permissionCodes(), "0", now, null), ACTOR, now);
        repository.assignInitialRoot(member, applicationId, roleId, command.changeId(), now);
        long policyVersion = policy.increment(member.getTenantId(), ACTOR);
        events.enqueue(new AuthorizationEventVO(command.identityTenantId(), "ROLE", role.resourceId(),
                "ROLE_PERMISSION_CHANGED", Map.of("catalogScopeId", target.catalogScopeId(), "roleId", role.resourceId(),
                "permissionVersion", mutation.version(), "policyVersion", Long.toString(policyVersion)), command.changeId()));
    }

    private static ResponseStatusException catalogNotReady() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "CATALOG_NOT_READY");
    }

    private static ResponseStatusException policyConflict() {
        return new ResponseStatusException(HttpStatus.CONFLICT, "AUTHORIZATION_POLICY_PROFILE_MISMATCH");
    }

    private record ApplicationAuthorizationVO(String code, ApplicationTemplateVO template, ScopeState scope) { }
}

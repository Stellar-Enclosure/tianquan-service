package top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.PessimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import top.egon.cola.component.common.crypto.digest.Digests;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityDirectoryContext;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repository.IdentityUserRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.OAuthHumanIssuerProperties;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.TenantIngressIdentityProvisionProperties;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.config.TenantIngressIdentityProvisionProperties.EnvironmentBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO.ClientBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO.ResourceOwnerBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.CreateOAuthClientDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ApplicationResult;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ModeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.OutcomeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ReceiptResult;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.StepEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.VerifyQuery;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.OAuthClientPurposeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.RealmTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthClientRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.TenantIngressIdentityProvisionRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.TenantIngressIdentityProvisionRepository.BindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.TenantIngressIdentityProvisionRepository.OperationBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.OAuthClientService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityService.Caller;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.repository.OAuthGrantRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.resource.repository.OAuthResourceRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.domain.bo.IdentityTenantBO;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.domain.bo.IdentityTenantMembershipBO;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.repo.IdentityTenantRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.service.TenantMembershipService;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.service.TenantService;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUserStatus;
import top.egon.cola.platform.tianquan.shoubing.core.oauth.OAuthClient;
import top.egon.cola.platform.tianquan.shoubing.core.port.TenantMembershipPort;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ClientResourceGrant;
import top.egon.cola.platform.tianquan.shoubing.core.resource.ResourceGrantType;

import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressFormats;

@Service("tenantIngressIdentityProvisionService")
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@EnableConfigurationProperties(TenantIngressIdentityProvisionProperties.class)
public class TenantIngressIdentityProvisionService {
    private static final String ACTOR = "tenant-ingress";
    private static final String ACTIVE = "ACTIVE";
    private static final int MAX_TRANSACTION_ATTEMPTS = 3;

    private final TenantIngressIdentityProvisionProperties properties;
    private final TenantIngressIdentityProvisionRepository ledger;
    private final IdentityDirectoryContext directory;
    private final IdentityTenantRepository catalog;
    private final IdentityUserRepository users;
    @Qualifier("tenantServiceImpl")
    private final TenantService tenants;
    @Qualifier("tenantMembershipServiceImpl")
    private final TenantMembershipService memberships;
    private final OAuthRealmBootstrapService realmBootstrap;
    private final OAuthManagementRealmResolver realms;
    private final OAuthClientService clientService;
    private final OAuthClientRepository clients;
    private final OAuthResourceRepository resources;
    private final OAuthGrantRepository grants;
    private final OAuthHumanIssuerProperties staticIssuers;
    private final OAuthExecutionPrimaryGuard primary;
    @Qualifier("transactionManager")
    private final PlatformTransactionManager transactionManager;
    @Qualifier("jacksonObjectMapper")
    private final ObjectMapper mapper;
    @Qualifier("oauthPublicOrigin")
    private final URI legacyOrigin;

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public ReceiptResult validate(Caller caller, TenantIngressIdentityProvisionDTO command) {
        EnvironmentBO policy = requireCaller(caller, command.environment(), false);
        validateCommand(policy, command);
        primary.requirePrimaryTransaction();
        String callerKey = callerKey(caller);
        long revision = decimal(command.desiredRevision());
        var binding = ledger.binding(command.environment(), command.bindingCode()).orElse(null);
        ReceiptResult original = replay(command, StepEnum.IDENTITY, callerKey, commandDigest(command));
        if (original != null) {
            if (command.mode() == ModeEnum.CREATE && !policy.initialAdminSubjects().contains(command.initialAdminSubject())) {
                throw new ProvisioningException(HttpStatus.FORBIDDEN, "TENANT_INGRESS_INITIAL_ADMIN_FORBIDDEN");
            }
            validateApplications(policy, command);
            return receipt(OutcomeEnum.VALIDATED, null, command,
                    activeFacts(original.identityTenantId(), original.adminSubject(), false), null, List.of());
        }
        EligibilityBO eligibility = eligibility(policy, command, binding, callerKey, revision, false);
        validateApplications(policy, command);
        return receipt(OutcomeEnum.VALIDATED, null, command, eligibility, null, List.of());
    }

    public ReceiptResult execute(Caller caller, TenantIngressIdentityProvisionDTO command) {
        EnvironmentBO policy = requireCaller(caller, command.environment(), false);
        validateCommand(policy, command);
        if (command.step() == null) throw invalid();
        String callerKey = callerKey(caller);
        String digest = commandDigest(command);
        var transaction = new TransactionTemplate(transactionManager);
        transaction.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
        transaction.setTimeout(10);
        for (int attempt = 1; ; attempt++) {
            try {
                return Objects.requireNonNull(transaction.execute(status -> execute(policy, command, callerKey, digest)));
            } catch (PessimisticLockingFailureException transientFailure) {
                if (attempt == MAX_TRANSACTION_ATTEMPTS) {
                    log.warn("Tenant ingress identity owner contention step={} type={}",
                            command.step(), transientFailure.getClass().getSimpleName());
                    throw unavailable();
                }
            } catch (DataIntegrityViolationException failure) {
                if (failure.getMostSpecificCause() instanceof java.sql.SQLException cause
                        && "23505".equals(cause.getSQLState())) {
                    throw conflict();
                }
                throw failure;
            }
        }
    }

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public ReceiptResult verify(Caller caller, VerifyQuery query) {
        requireCaller(caller, query.environment(), true);
        operationId(query.changeId());
        decimal(query.desiredRevision());
        decimal(query.identityTenantId());
        primary.requirePrimaryTransaction();
        var proof = ledger.operation(query.environment(), query.bindingCode(), query.changeId(), StepEnum.IDENTITY)
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
        var operation = proof.receipt();
        if (!operation.requestDigest().equals(query.requestDigest())
                || !operation.desiredRevision().equals(query.desiredRevision())
                || !operation.identityTenantId().equals(query.identityTenantId())) {
            throw conflict();
        }
        var binding = ledger.binding(query.environment(), query.bindingCode())
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
        if (!binding.originChangeId().equals(operation.originChangeId()) || !binding.caller().equals(proof.caller())
                || !Objects.equals(binding.identityTenantId(), decimal(query.identityTenantId()))
                || binding.mode() != operation.mode() || !Objects.equals(binding.adminSubject(), operation.adminSubject())) {
            throw conflict();
        }
        if (!query.changeId().equals(binding.originChangeId())) {
            var origin = ledger.operation(query.environment(), query.bindingCode(), binding.originChangeId(), StepEnum.IDENTITY)
                    .orElseThrow(TenantIngressIdentityProvisionService::conflict);
            if (!origin.caller().equals(binding.caller()) || !origin.receipt().identityTenantId().equals(operation.identityTenantId())
                    || !origin.receipt().originChangeId().equals(binding.originChangeId())) {
                throw conflict();
            }
        }
        var clientProof = ledger.operation(query.environment(), query.bindingCode(), query.changeId(), StepEnum.CLIENTS)
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
        var clientReceipt = clientProof.receipt();
        if (!proof.caller().equals(clientProof.caller()) || !proof.commandDigest().equals(clientProof.commandDigest())
                || clientReceipt.outcome() != OutcomeEnum.COMPLETED || clientReceipt.step() != StepEnum.CLIENTS
                || !query.changeId().equals(clientReceipt.changeId()) || !query.bindingCode().equals(clientReceipt.bindingCode())
                || !query.environment().equals(clientReceipt.environment())
                || !operation.originChangeId().equals(clientReceipt.originChangeId())
                || !query.desiredRevision().equals(clientReceipt.desiredRevision())
                || !query.requestDigest().equals(clientReceipt.requestDigest())
                || !query.identityTenantId().equals(clientReceipt.identityTenantId()) || operation.mode() != clientReceipt.mode()
                || !query.applications().equals(clientReceipt.applications().stream().map(ApplicationResult::app).sorted().toList())) {
            throw conflict();
        }
        var observed = activeFacts(operation.identityTenantId(), operation.adminSubject(), false);
        if (!observed.identityTenantCode().equals(operation.identityTenantCode())) throw conflict();
        return new ReceiptResult(OutcomeEnum.VERIFIED, StepEnum.IDENTITY, operation.changeId(), operation.originChangeId(),
                operation.bindingCode(), operation.desiredRevision(), operation.requestDigest(), operation.environment(),
                operation.mode(), observed.identityTenantId(), observed.identityTenantCode(), observed.adminSubject(),
                ACTIVE, observed.identityState(), observed.membershipState(), null, List.of());
    }

    private ReceiptResult execute(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command, String caller, String digest) {
        primary.requirePrimaryTransaction();
        var original = replay(command, command.step(), caller, digest);
        if (original != null) return original;
        long revision = decimal(command.desiredRevision());
        var binding = ledger.lock(command.environment(), command.bindingCode()).orElse(null);
        if (binding == null && command.step() == StepEnum.IDENTITY && command.changeId().equals(command.originChangeId())) {
            binding = ledger.claim(command, caller).orElseThrow(TenantIngressIdentityProvisionService::conflict);
        }
        if (binding == null) throw conflict();
        original = replay(command, command.step(), caller, digest);
        if (original != null) return original;
        if (binding.revision() > revision) throw conflict();

        ReceiptResult completed = switch (command.step()) {
            case IDENTITY -> initializeIdentity(policy, command, binding, caller, revision);
            case CLIENTS -> initializeClients(policy, command, binding, caller, digest, revision);
        };
        ledger.record(completed, digest, caller);
        return completed;
    }

    private ReceiptResult initializeIdentity(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command,
            BindingBO binding, String caller, long revision) {
        EligibilityBO facts = eligibility(policy, command, binding, caller, revision, true);
        validateApplications(policy, command);
        if (facts.identityTenantId() == null) {
            var tenant = tenants.create(new TenantService.CreateTenantCommand(command.bindingCode(), command.name(), "{}", ACTOR));
            tenant = tenants.update(tenant.tenantId(), new TenantService.UpdateTenantCommand(
                    tenant.version(), null, null, IdentityTenantBO.Status.ACTIVE, ACTOR));
            memberships.upsert(new TenantMembershipService.UpsertMembershipCommand(tenant.tenantId(),
                    command.initialAdminSubject(), IdentityTenantMembershipBO.Status.ACTIVE, null, ACTOR));
            facts = activeFacts(tenant.tenantId(), command.initialAdminSubject(), true);
        }
        long tenantId = decimal(facts.identityTenantId());
        requireStaticCompatibility(tenantId, command.authHost(), binding.facts());
        realmBootstrap.ensureReady(canonicalRealm(tenantId));
        ledger.update(binding, tenantId, revision, binding.facts());
        return receipt(OutcomeEnum.COMPLETED, StepEnum.IDENTITY, command, facts, null, List.of());
    }

    private ReceiptResult initializeClients(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command,
            BindingBO binding, String caller, String digest, long revision) {
        var identity = replay(command, StepEnum.IDENTITY, caller, digest);
        if (identity == null || binding.revision() != revision || !Objects.equals(binding.identityTenantId(),
                decimal(identity.identityTenantId()))) {
            throw conflict();
        }
        requireOwner(command, binding, caller);
        var facts = activeFacts(identity.identityTenantId(), identity.adminSubject(), true);
        var realm = realms.resolveTenantRealm(facts.identityTenantId());
        var platform = realms.platformRealm();
        var issuer = URI.create("https://" + command.authHost());
        var registered = new ArrayList<ClientBindingBO>();
        if (binding.facts() != null) registered.addAll(binding.facts().clients());
        var applications = new ArrayList<ApplicationResult>();
        for (String app : command.applications()) {
            var candidate = application(policy, command, app, platform);
            var existing = registered.stream().filter(value -> value.appCode().equals(app)).findFirst().orElse(null);
            if (existing == null) {
                if (clients.findByClientId(realm, candidate.binding().clientId()).isPresent()) throw conflict();
                register(realm, platform, candidate.binding());
                registered.add(candidate.binding());
            } else {
                if (!existing.equals(candidate.binding())) throw conflict();
                requireRegistration(realm, platform, issuer, binding.facts(), existing);
            }
            applications.add(candidate.result());
        }
        registered.sort(java.util.Comparator.comparing(ClientBindingBO::appCode));
        var durable = new OAuthHumanIssuerBindingBO(decimal(facts.identityTenantId()), issuer, registered);
        requireStaticCompatibility(durable.tenantId(), command.authHost(), durable);
        ledger.update(binding, durable.tenantId(), revision, durable);
        return receipt(OutcomeEnum.COMPLETED, StepEnum.CLIENTS, command, facts, issuer.toASCIIString(), applications);
    }

    private EligibilityBO eligibility(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command, BindingBO binding,
            String caller, long revision, boolean write) {
        if (binding != null) {
            requireOwner(command, binding, caller);
            if (binding.identityTenantId() != null) {
                if (binding.revision() >= revision) throw conflict();
                var origin = ledger.operation(command.environment(), command.bindingCode(), command.originChangeId(), StepEnum.IDENTITY)
                        .orElseThrow(TenantIngressIdentityProvisionService::conflict);
                if (!origin.caller().equals(caller) || !origin.receipt().originChangeId().equals(command.originChangeId())
                        || !origin.receipt().identityTenantId().equals(binding.identityTenantId().toString())) {
                    throw conflict();
                }
                return activeFacts(binding.identityTenantId().toString(), binding.adminSubject(), write);
            }
        }
        if (!command.changeId().equals(command.originChangeId())) throw conflict();
        if (command.mode() == ModeEnum.ADOPT) {
            return activeFacts(command.identityTenantId(), null, write);
        }
        if (!policy.initialAdminSubjects().contains(command.initialAdminSubject()) || !activeUser(command.initialAdminSubject(), write)) {
            throw new ProvisioningException(HttpStatus.FORBIDDEN, "TENANT_INGRESS_INITIAL_ADMIN_FORBIDDEN");
        }
        if (catalog.existsByTenantCodeIgnoreCase(command.bindingCode())) throw conflict();
        return new EligibilityBO(null, null, command.initialAdminSubject(), null, ACTIVE, null);
    }

    private boolean activeUser(String subject, boolean write) {
        var user = write ? users.findByIdentitySubForUpdate(subject) : users.findByIdentitySub(subject);
        return user.filter(value -> subject.equals(value.id()) && value.status() == IdentityUserStatus.ACTIVE).isPresent();
    }

    private EligibilityBO activeFacts(String tenantId, String subject, boolean write) {
        long tenantKey = decimal(tenantId);
        if (tenantKey == directory.directoryPartitionId()) throw conflict();
        var result = (write ? catalog.findByIdForUpdate(tenantId) : catalog.findById(tenantId))
                .filter(tenant -> tenant.getStatus() == IdentityTenantBO.Status.ACTIVE
                        && tenantId.equals(tenant.getIdentityTenantId()))
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
        if (subject != null) {
            if (!activeUser(subject, write)) throw conflict();
            try {
                var member = memberships.resolve(subject, tenantId);
                if (!tenantId.equals(member.tenantId()) || !subject.equals(member.identitySub())
                        || member.tenantStatus() != IdentityTenantBO.Status.ACTIVE
                        || member.identityStatus() != IdentityUserStatus.ACTIVE
                        || member.membershipStatus() != IdentityTenantMembershipBO.Status.ACTIVE
                        || member.effectiveStatus() != TenantMembershipPort.MembershipStatus.ACTIVE) {
                    throw conflict();
                }
            } catch (IllegalStateException failure) {
                if ("membership not found".equals(failure.getMessage())) throw conflict();
                throw failure;
            }
        }
        return new EligibilityBO(tenantId, result.getTenantCode(), subject, ACTIVE,
                subject == null ? null : ACTIVE, subject == null ? null : ACTIVE);
    }

    private void validateApplications(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command) {
        TrustedRealmBO platform = realms.platformRealm();
        command.applications().forEach(app -> application(policy, command, app, platform));
    }

    private RegistrationBO application(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command,
            String app, TrustedRealmBO platform) {
        var template = policy.template(app);
        if (template == null) throw unavailable();
        var owner = new ResourceOwnerBO(template.resourceServerId(), template.resourceUri(), template.businessCode(),
                template.applicationCode(), policy.environment(), template.managementClientId(),
                template.rbacApplicationCode(), template.entryPermissionCode());
        resources.findByResourceServerId(platform, owner.resourceServerId()).filter(owner::matches)
                .orElseThrow(TenantIngressIdentityProvisionService::unavailable);
        String path = "tianquan-jianshen".equals(app) ? "jianshen" : app;
        String origin = "https://" + command.host();
        String registration = path + "-path-v1";
        String client = "stellar-" + command.environment() + "-" + command.bindingCode() + "-" + path;
        URI resource = URI.create(origin + "/" + path + "/api");
        URI redirect = URI.create(origin + "/" + path + "/auth/oidc/callback/" + registration);
        URI popup = "portal".equals(app) ? null : URI.create(origin + "/" + path + "/auth/oidc/popup/" + registration);
        URI embedded = "portal".equals(app) ? null : URI.create(origin + "/auth/oidc/child-popup/" + app + "/" + registration);
        List<URI> redirects = popup == null ? List.of(redirect) : List.of(redirect, popup, embedded);
        return new RegistrationBO(new ClientBindingBO(app, client, resource, redirects, owner, template.scopes()),
                new ApplicationResult(app, registration, client, resource.toASCIIString(), redirect.toASCIIString(),
                        popup == null ? null : popup.toASCIIString(), embedded == null ? null : embedded.toASCIIString(),
                        template.scopes()));
    }

    private void register(TrustedRealmBO realm, TrustedRealmBO platform, ClientBindingBO binding) {
        clientService.createIngress(realm, platform, CreateOAuthClientDTO.builder()
                .clientId(binding.clientId()).clientName(binding.appCode() + " tenant ingress")
                .clientType(OAuthClient.ClientType.PUBLIC).purpose(OAuthClientPurposeEnum.USER)
                .accessTokenTtlSeconds(300).refreshTokenTtlSeconds(0).browserBound(false)
                .redirectUris(binding.redirectUris().stream().map(URI::toASCIIString).toList())
                .resourceUris(List.of(binding.resource().toASCIIString())).allowedScopes(binding.approvedScopes())
                .postLogoutRedirectUris(List.of()).build(), ACTOR, binding);
    }

    private void requireRegistration(TrustedRealmBO realm, TrustedRealmBO platform, URI issuer,
            OAuthHumanIssuerBindingBO facts, ClientBindingBO binding) {
        if (!facts.issuer().equals(issuer)) throw conflict();
        var client = clients.findByClientId(realm, binding.clientId())
                .filter(value -> value.getStatus() == OAuthClient.Status.ACTIVE && facts.matchesClient(value))
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
        var resource = resources.findByResourceServerId(platform, binding.resourceOwner().resourceServerId())
                .filter(binding.resourceOwner()::matches).orElseThrow(TenantIngressIdentityProvisionService::conflict);
        var businessScopes = binding.approvedScopes().stream()
                .filter(scope -> !List.of("openid", "profile", "email").contains(scope)).toList();
        grants.findGrant(realm, client.getId(), resource.getResourceServerId(), ResourceGrantType.USER_DELEGATION)
                .filter(grant -> grant.getStatus() == ClientResourceGrant.Status.ACTIVE
                        && Objects.equals(grant.getResourceVersion(), resource.getVersion())
                        && grant.getAllowedScopes() != null && grant.getAllowedScopes().equals(businessScopes))
                .orElseThrow(TenantIngressIdentityProvisionService::conflict);
    }

    private void requireStaticCompatibility(long tenantId, String host, OAuthHumanIssuerBindingBO proposed) {
        URI issuer = URI.create("https://" + host);
        var forIssuer = staticIssuers.forIssuer(issuer);
        var forTenant = staticIssuers.forTenant(tenantId);
        if (forIssuer != null && forIssuer.tenantId() != tenantId || forTenant != null && !issuer.equals(forTenant.issuer())
                || proposed != null && forTenant != null
                && forTenant.clients().stream().anyMatch(value -> !proposed.containsProtocolBinding(value))) {
            throw conflict();
        }
    }

    private TrustedRealmBO canonicalRealm(long tenantId) {
        return TrustedRealmBO.builder().issuer(legacyOrigin.resolve("/tenants/" + tenantId))
                .realmKey("tenant:" + tenantId).realmType(RealmTypeEnum.TENANT)
                .businessTenantId(tenantId).storagePartitionId(tenantId).trustVersion(0L).build();
    }

    private ReceiptResult replay(TenantIngressIdentityProvisionDTO command, StepEnum step, String caller, String digest) {
        return ledger.operation(command.environment(), command.bindingCode(), command.changeId(), step)
                .map(operation -> {
                    if (!operation.commandDigest().equals(digest) || !operation.caller().equals(caller)) throw conflict();
                    return operation.receipt();
                }).orElse(null);
    }

    private static void requireOwner(TenantIngressIdentityProvisionDTO command, BindingBO binding, String caller) {
        if (!binding.originChangeId().equals(command.originChangeId()) || !binding.caller().equals(caller)
                || !binding.host().equals(command.host()) || !binding.authHost().equals(command.authHost())
                || binding.mode() != command.mode() || !Objects.equals(binding.adminSubject(), command.initialAdminSubject())
                || command.mode() == ModeEnum.ADOPT && binding.identityTenantId() != null
                && !binding.identityTenantId().toString().equals(command.identityTenantId())) {
            throw conflict();
        }
    }

    private EnvironmentBO requireCaller(Caller caller, String environment, boolean verification) {
        var policy = properties.environment(environment);
        if (caller == null || policy == null
                || !caller.principal().scopes().contains(verification ? TenantIngressIdentityProvisionDTO.VERIFY_SCOPE
                : TenantIngressIdentityProvisionDTO.PROVISION_SCOPE)
                || (verification ? policy.verificationCallers() : policy.provisioningCallers()).stream()
                .noneMatch(value -> value.matchesCaller(caller, environment))) {
            throw new ProvisioningException(HttpStatus.FORBIDDEN, "TENANT_INGRESS_IDENTITY_CALLER_FORBIDDEN");
        }
        return policy;
    }

    private static void validateCommand(EnvironmentBO policy, TenantIngressIdentityProvisionDTO command) {
        operationId(command.changeId());
        operationId(command.originChangeId());
        decimal(command.desiredRevision());
        String expected = command.bindingCode() + "." + policy.domainSuffix();
        var apps = command.applications();
        if (!expected.equals(command.host()) || !("auth-" + expected).equals(command.authHost())
                || !TenantIngressFormats.appHost(command.host())
                || !command.name().equals(command.name().strip()) || command.name().chars().anyMatch(Character::isISOControl)
                || !apps.contains("portal") || !apps.equals(apps.stream().distinct().sorted().toList())
                || command.mode() == ModeEnum.CREATE && (command.initialAdminSubject() == null || command.identityTenantId() != null)
                || command.mode() == ModeEnum.ADOPT && (command.initialAdminSubject() != null || command.identityTenantId() == null)) {
            throw invalid();
        }
        if (command.identityTenantId() != null) decimal(command.identityTenantId());
    }

    private String commandDigest(TenantIngressIdentityProvisionDTO command) {
        try {
            return Digests.sha256Hex(mapper.writeValueAsString(command.withoutStep()));
        } catch (JsonProcessingException failure) {
            throw new IllegalStateException("TENANT_INGRESS_IDENTITY_COMMAND_HASH_FAILED", failure);
        }
    }

    private static String callerKey(Caller caller) {
        var principal = caller.principal();
        String scopeCode = switch (principal.scopeContext()) {
            case TENANT -> "TENANT";
            case PLATFORM -> "PLATFORM";
        };
        return Digests.sha256Hex(String.join("\n", caller.realm().getIssuer().toASCIIString(), principal.clientId(),
                principal.appId(), principal.sourceBizCode(), principal.sourceAppCode(), principal.sourceEnvironment(),
                scopeCode, caller.sourceResource().toASCIIString(), Long.toString(caller.clientPk())));
    }

    private static void operationId(String value) {
        if (!value.contains("-")) decimal(value);
    }

    private static long decimal(String value) {
        if (value == null || !value.matches(TenantIngressIdentityProvisionDTO.POSITIVE_LONG)) throw invalid();
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException failure) {
            throw invalid();
        }
    }

    private static ReceiptResult receipt(OutcomeEnum outcome, StepEnum step, TenantIngressIdentityProvisionDTO command,
            EligibilityBO facts, String issuer, List<ApplicationResult> applications) {
        return new ReceiptResult(outcome, step, command.changeId(), command.originChangeId(), command.bindingCode(),
                command.desiredRevision(), command.requestDigest(), command.environment(), command.mode(),
                facts.identityTenantId(), facts.identityTenantCode(), facts.adminSubject(), facts.tenantState(),
                facts.identityState(), facts.membershipState(), issuer, applications);
    }

    private static ProvisioningException conflict() {
        return new ProvisioningException(HttpStatus.CONFLICT, "TENANT_INGRESS_IDENTITY_CONFLICT");
    }

    private static ProvisioningException invalid() {
        return new ProvisioningException(HttpStatus.BAD_REQUEST, "TENANT_INGRESS_IDENTITY_INVALID");
    }

    private static ProvisioningException unavailable() {
        return new ProvisioningException(HttpStatus.SERVICE_UNAVAILABLE, "TENANT_INGRESS_IDENTITY_UNAVAILABLE");
    }

    private record EligibilityBO(String identityTenantId, String identityTenantCode, String adminSubject,
            String tenantState, String identityState, String membershipState) { }

    private record RegistrationBO(ClientBindingBO binding, ApplicationResult result) { }

    public static final class ProvisioningException extends RuntimeException {
        private final HttpStatus status;

        ProvisioningException(HttpStatus status, String code) {
            super(code);
            this.status = status;
        }

        public HttpStatus status() { return status; }
    }
}

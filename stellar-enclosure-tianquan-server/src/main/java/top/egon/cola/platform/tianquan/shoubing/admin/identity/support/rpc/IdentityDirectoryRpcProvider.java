package top.egon.cola.platform.tianquan.shoubing.admin.identity.support.rpc;

import com.google.protobuf.Message;
import lombok.NonNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;
import top.egon.cola.component.rpc.annotation.EgonRpcProvider;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.IdentityProfileDetailsVO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityUserDirectory;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.support.IdentityMobileNormalizer;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.domain.bo.IdentityTenantBO;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.domain.bo.IdentityTenantMembershipBO;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.service.TenantMembershipService;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUser;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUserStatus;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.IdentityDirectoryRpc;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.GetTenantMembershipRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.GetTenantMembershipResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.IdentityProfile;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.IdentityDirectoryServiceGrpc;
import top.egon.cola.platform.tianquan.shoubing.starter.security.rpc.IdpRpcAdmissionIdentityResolver;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.IdentityStatus;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.MembershipStatus;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantMembershipProfile;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantStatus;

import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetTenantIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetTenantIdentityProfilesResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.FindTenantIdentityByMobileRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.FindTenantIdentityByMobileResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.SearchTenantIdentitySubjectsRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.SearchTenantIdentitySubjectsResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Maps the Tianquan-Shoubing identity directory to the minimal read-only RPC projection consumed by RBAC.
 */
@EgonRpcProvider
@Component("identityDirectoryRpcProvider")
@ConditionalOnProperty(prefix = "egon.cola.component.rpc.provider", name = "enabled", havingValue = "true")
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public final class IdentityDirectoryRpcProvider
        implements IdentityDirectoryRpc {

    private static final int MIN_SUBJECTS = 1;
    private static final int MAX_SUBJECTS = 100;
    private static final int MAX_SEARCH_PAGE = 500;
    private static final int MAX_QUERY_LENGTH = 200;

    @NonNull @Qualifier("mpIdentityUserDirectory") private final IdentityUserDirectory directory;
    @NonNull @Qualifier("tenantMembershipServiceImpl") private final TenantMembershipService memberships;
    @NonNull @Qualifier("idpClock") private final java.time.Clock clock;
    @Qualifier("idpObservedVerificationComponent")
    private final top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent observations;
    @NonNull @Qualifier("idpRpcAdmissionIdentityResolver")
    private final IdpRpcAdmissionIdentityResolver methodIdentity;

    public IdentityDirectoryRpcProvider(
            IdentityUserDirectory directory,
            TenantMembershipService memberships
    ) {
        this(directory, memberships, java.time.Clock.systemUTC(), null);
    }

    public IdentityDirectoryRpcProvider(IdentityUserDirectory directory, TenantMembershipService memberships,
            @org.springframework.beans.factory.annotation.Qualifier("idpClock") java.time.Clock clock,
            top.egon.cola.platform.tianquan.shoubing.starter.security.IdpObservedVerificationComponent observations) {
        this(directory, memberships, clock, observations, new IdpRpcAdmissionIdentityResolver());
    }

    @Override
    public BatchGetIdentityProfilesResponse batchGetIdentityProfiles(
            BatchGetIdentityProfilesRequest request) {
        Objects.requireNonNull(request, "request");
        requireService(IdentityDirectoryServiceGrpc.getBatchGetIdentityProfilesMethod().getFullMethodName(), request, null);
        List<String> subjects = normalizedSubjects(request.getSubjectsList());
        LinkedHashMap<String, IdentityUser> users = new LinkedHashMap<>();
        for (IdentityUser user : Objects.requireNonNull(
                directory.list(), "directory.list()")) {
            users.putIfAbsent(user.id(), user);
        }

        BatchGetIdentityProfilesResponse.Builder response =
                BatchGetIdentityProfilesResponse.newBuilder();
        for (String subject : subjects) {
            IdentityUser user = users.get(subject);
            if (user == null) {
                response.addMissingSubjects(subject);
                continue;
            }
            response.addProfiles(IdentityProfile.newBuilder()
                    .setSubject(user.id())
                    .setUsername(user.username())
                    .setDisplayName(user.displayName())
                    .setStatus(user.status().name())
                    .setVersion(user.version())
                    .build());
        }
        return response.build();
    }

    @Override
    public GetTenantMembershipResponse getTenantMembership(
            GetTenantMembershipRequest request
    ) {
        Objects.requireNonNull(request, "request");
        String tenantId = tenantId(request.getTenantId());
        requireService(IdentityDirectoryServiceGrpc.getGetTenantMembershipMethod().getFullMethodName(), request, tenantId);
        String identitySub = identitySub(request.getIdentitySub());
        TenantMembershipService.TenantMembershipProfile profile;
        try {
            profile = memberships.resolve(identitySub, tenantId);
        } catch (IllegalStateException exception) {
            if (isNotFound(exception)) {
                throw new NoSuchElementException("tenant membership not found");
            }
            throw exception;
        }
        if (profile == null) {
            throw new NoSuchElementException("tenant membership not found");
        }
        if (!tenantId.equals(profile.tenantId())
                || !identitySub.equals(profile.identitySub())) {
            throw new IllegalStateException(
                    "tenant membership response is not bound to request"
            );
        }
        return GetTenantMembershipResponse.newBuilder()
                .setProfile(TenantMembershipProfile.newBuilder()
                        .setTenantId(profile.tenantId())
                        .setIdentitySub(profile.identitySub())
                        .setTenantStatus(tenantStatus(profile.tenantStatus()))
                        .setMembershipStatus(membershipStatus(
                                profile.membershipStatus()
                        ))
                        .setMembershipVersion(profile.membershipVersion())
                        .setIdentityStatus(identityStatus(
                                profile.identityStatus()
                        ))
                        .build())
                .build();
    }

    @Override
    public FindTenantIdentityByMobileResponse findTenantIdentityByMobile(FindTenantIdentityByMobileRequest request) {
        Objects.requireNonNull(request, "request");
        String tenantId = businessTenantId(request.getTenantId());
        requireService(IdentityDirectoryServiceGrpc.getFindTenantIdentityByMobileMethod().getFullMethodName(),
                request, tenantId);
        String mobile = IdentityMobileNormalizer.e164(request.getMobile());
        var response = FindTenantIdentityByMobileResponse.newBuilder();
        readDirectory(() -> directory.findTenantProfileByMobile(tenantId, mobile))
                .ifPresent(profile -> response.setProfile(tenantProfile(profile)));
        return response.build();
    }

    @Override
    public BatchGetTenantIdentityProfilesResponse batchGetTenantIdentityProfiles(BatchGetTenantIdentityProfilesRequest request) {
        Objects.requireNonNull(request, "request");
        String tenantId = businessTenantId(request.getTenantId());
        requireService(IdentityDirectoryServiceGrpc.getBatchGetTenantIdentityProfilesMethod().getFullMethodName(),
                request, tenantId);
        List<String> subjects = normalizedSubjects(request.getSubjectsList()).stream()
                .map(IdentityDirectoryRpcProvider::checkedSubject)
                .toList();
        var profiles = new LinkedHashMap<String, IdentityProfileDetailsVO>();
        for (var profile : readDirectory(() -> directory.findTenantProfiles(tenantId, subjects))) {
            profiles.put(profile.subject(), profile);
        }
        var response = BatchGetTenantIdentityProfilesResponse.newBuilder();
        for (String subject : subjects) {
            IdentityProfileDetailsVO profile = profiles.get(subject);
            if (profile == null) {
                response.addMissingSubjects(subject);
            } else {
                response.addProfiles(tenantProfile(profile));
            }
        }
        return response.build();
    }

    @Override
    public SearchTenantIdentitySubjectsResponse searchTenantIdentitySubjects(SearchTenantIdentitySubjectsRequest request) {
        Objects.requireNonNull(request, "request");
        String tenantId = businessTenantId(request.getTenantId());
        requireService(IdentityDirectoryServiceGrpc.getSearchTenantIdentitySubjectsMethod().getFullMethodName(),
                request, tenantId);
        String rawQuery = request.getQuery();
        String query = rawQuery.strip();
        if (query.isBlank() || rawQuery.length() > MAX_QUERY_LENGTH || query.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("query is invalid");
        }
        int size = request.getSize();
        if (size < 1 || size > MAX_SEARCH_PAGE) {
            throw new IllegalArgumentException("size must be between 1 and 500");
        }
        String after = request.getAfterSubject().isEmpty() ? "" : checkedSubject(request.getAfterSubject());
        List<String> matches = readDirectory(() -> directory.searchTenantSubjects(tenantId, query, after, size + 1));
        if (matches.size() <= size) {
            return SearchTenantIdentitySubjectsResponse.newBuilder().addAllSubjects(matches).build();
        }
        return SearchTenantIdentitySubjectsResponse.newBuilder()
                .addAllSubjects(matches.subList(0, size))
                .setHasMore(true)
                .setNextAfterSubject(matches.get(size - 1))
                .build();
    }

    private static TenantIdentityProfile tenantProfile(IdentityProfileDetailsVO profile) {
        var builder = TenantIdentityProfile.newBuilder()
                .setSubject(profile.subject())
                .setUsername(profile.username())
                .setDisplayName(profile.displayName())
                .setStatus(profile.status())
                .setVersion(profile.version());
        if (profile.mobile() != null) builder.setMobile(profile.mobile());
        if (profile.email() != null) builder.setEmail(profile.email());
        if (profile.avatarUrl() != null) builder.setAvatarUrl(profile.avatarUrl());
        if (profile.gender() != null) builder.setGender(profile.gender().getCode());
        return builder.build();
    }

    private static <T> T readDirectory(Supplier<T> read) {
        try {
            return read.get();
        } catch (DataAccessException | TransactionException unavailable) {
            log.warn("Tenant identity directory read failed: type={}", unavailable.getClass().getSimpleName());
            throw new AuthenticationServiceException("IDENTITY_DIRECTORY_UNAVAILABLE");
        }
    }

    private static String businessTenantId(String value) {
        try {
            long tenantId = Long.parseLong(value);
            if (tenantId > 0 && Long.toString(tenantId).equals(value)) {
                return value;
            }
        } catch (NumberFormatException ignored) {
            // The public error omits the raw ID.
        }
        throw new IllegalArgumentException("tenantId is invalid");
    }

    private static String checkedSubject(String value) {
        String subject = identitySub(value);
        if (subject.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("identitySub is invalid");
        }
        return subject;
    }

    /** Identity authority terminates locally; this proof gate never calls the RBAC authority that consumes it. */
    private void requireService(String fullMethodName, Message request, String requestedTenant) {
        var principal = top.egon.cola.platform.tianquan.shoubing.starter.security.rpc.IdpRpcSecurityContext.currentPrincipalOrNull();
        var proof = top.egon.cola.platform.tianquan.shoubing.starter.security.rpc.IdpRpcSecurityContext.currentProofOrNull();
        var authentication = org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication();
        if (!(principal instanceof top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal service)
                || authentication == null || !authentication.isAuthenticated() || authentication.getPrincipal() != principal
                || proof == null || !proof.equals(authentication.getDetails())
                || !proof.resource().equals(service.resourceUri()) || !service.expiresAt().isAfter(clock.instant())
                || service.scopeContext() != top.egon.cola.platform.tianquan.shoubing.contract.ServiceTokenContext.TENANT
                || service.tenantId() == null || !service.scopes().contains("identity:read")
                || requestedTenant != null && !requestedTenant.equals(service.tenantId())) {
            denyService(proof);
        }
        try {
            // This is a read-only identity bridge. The native server remains the sole owner of quota admission.
            var admitted = methodIdentity.resolve(fullMethodName, request);
            var service = (top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal) principal;
            if (!Long.toString(admitted.tenantId()).equals(service.tenantId())
                    || !admitted.clientId().equals(service.clientId())
                    || !admitted.resource().equals(service.resourceUri().toASCIIString())) denyService(proof);
        } catch (io.grpc.StatusRuntimeException rejected) {
            if (rejected.getStatus().getCode() != io.grpc.Status.Code.UNAUTHENTICATED
                    && rejected.getStatus().getCode() != io.grpc.Status.Code.PERMISSION_DENIED) {
                throw new org.springframework.security.authentication.AuthenticationServiceException("IDENTITY_DIRECTORY_AUTHORITY_UNAVAILABLE");
            }
            denyService(proof);
        }
    }

    private void denyService(top.egon.cola.platform.tianquan.shoubing.starter.security.domain.TokenAuditProofBO proof) {
            if (observations != null && observations.enabled()) {
                var marker = top.egon.cola.platform.tianquan.shoubing.starter.security.rpc.IdpRpcSecurityContext.currentAuthorizationObservationContext();
                boolean confirmed = proof == null ? observations.authenticationFailure()
                        : marker == null ? observations.authorizationDenied(proof) : marker.denyOnce(() -> observations.authorizationDenied(proof));
                if (!confirmed) throw new org.springframework.security.authentication.AuthenticationServiceException("OAUTH_AUDIT_DELIVERY_UNAVAILABLE");
            }
            throw new org.springframework.security.access.AccessDeniedException("IDENTITY_DIRECTORY_SERVICE_REQUIRED");
    }

    private List<String> normalizedSubjects(List<String> values) {
        if (values.size() < MIN_SUBJECTS || values.size() > MAX_SUBJECTS) {
            throw new IllegalArgumentException(
                    "subjects must contain between 1 and 100 values");
        }
        LinkedHashMap<String, Boolean> unique = new LinkedHashMap<>();
        for (String value : values) {
            if (value == null || value.isBlank()
                    || !value.equals(value.trim())) {
                throw new IllegalArgumentException(
                        "subjects must contain non-blank values");
            }
            if (unique.putIfAbsent(value, Boolean.TRUE) != null) {
                throw new IllegalArgumentException(
                        "subjects must not contain duplicates");
            }
        }
        return List.copyOf(unique.keySet());
    }

    private static String tenantId(String value) {
        String normalized = required(value, "tenantId");
        if (normalized.length() > 64
                || !normalized.chars().allMatch(Character::isDigit)) {
            throw new IllegalArgumentException("tenantId is invalid");
        }
        return normalized;
    }

    private static String identitySub(String value) {
        String normalized = required(value, "identitySub");
        if (normalized.length() > 64) {
            throw new IllegalArgumentException("identitySub is invalid");
        }
        return normalized;
    }

    private static String required(String value, String field) {
        if (value == null || value.isBlank() || !value.equals(value.trim())) {
            throw new IllegalArgumentException(field + " is required");
        }
        return value;
    }

    private static boolean isNotFound(IllegalStateException exception) {
        String message = exception.getMessage();
        return "tenant not found".equals(message)
                || "identity user not found".equals(message)
                || "membership not found".equals(message);
    }

    private static TenantStatus tenantStatus(IdentityTenantBO.Status status) {
        return switch (Objects.requireNonNull(status, "tenantStatus")) {
            case INITIALIZING -> TenantStatus.TENANT_STATUS_INITIALIZING;
            case ACTIVE -> TenantStatus.TENANT_STATUS_ACTIVE;
            case SUSPENDED -> TenantStatus.TENANT_STATUS_SUSPENDED;
            case CLOSED -> TenantStatus.TENANT_STATUS_CLOSED;
        };
    }

    private static IdentityStatus identityStatus(IdentityUserStatus status) {
        return switch (Objects.requireNonNull(status, "identityStatus")) {
            case ACTIVE -> IdentityStatus.IDENTITY_STATUS_ACTIVE;
            case DISABLED -> IdentityStatus.IDENTITY_STATUS_DISABLED;
            case LOCKED -> IdentityStatus.IDENTITY_STATUS_LOCKED;
        };
    }

    private static MembershipStatus membershipStatus(
            IdentityTenantMembershipBO.Status status
    ) {
        return switch (Objects.requireNonNull(status, "membershipStatus")) {
            case ACTIVE -> MembershipStatus.MEMBERSHIP_STATUS_ACTIVE;
            case DISABLED -> MembershipStatus.MEMBERSHIP_STATUS_DISABLED;
        };
    }
}

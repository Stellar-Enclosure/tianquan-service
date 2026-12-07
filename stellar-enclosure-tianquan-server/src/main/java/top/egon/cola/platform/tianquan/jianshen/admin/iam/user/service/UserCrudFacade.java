package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service;

import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.component.common.core.validation.ValidationUtils;
import top.egon.cola.component.common.id.snowflake.SnowflakeIdGenerator;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.domain.dto.IdempotencyCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.domain.enums.IdempotencyOutcomeEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.domain.vo.IdempotencyClaimVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.service.IdempotencyService;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.CreateUserCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UpdateUserCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UpdateUserProfileDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.UserDirectoryVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.IdentityTenantMembershipDirectory;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.EmployeeNumberRuleRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.UserPersonnelRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

@Slf4j
@Service("userCrudFacade")
@Validated
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class UserCrudFacade {
    private static final Duration CREATE_RECEIPT_TTL = Duration.ofHours(24);

    @Qualifier("jpaSharedEM_entityManagerFactory")
    private final EntityManager entityManager;
    @Qualifier("jpaDatabaseClock")
    private final DatabaseClock databaseClock;
    @Qualifier("identityTenantMembershipDirectory")
    private final IdentityTenantMembershipDirectory memberships;
    @Qualifier("jpaUserPersonnelRepository")
    private final UserPersonnelRepository personnel;
    @Qualifier("userPersonnelQueryService")
    private final UserPersonnelQueryService personnelQuery;
    @Qualifier("idempotencyService")
    private final IdempotencyService idempotency;
    @Qualifier("egonColaValidationUtils")
    private final ValidationUtils validation;

    @Transactional
    public UserDirectoryVO create(Long tenantId, @Valid CreateUserCommandDTO command, String actorId) {
        return create(tenantId, command, actorId, null);
    }

    @Transactional
    public UserDirectoryVO create(Long tenantId, @Valid CreateUserCommandDTO command, String actorId, String requestKey) {
        String identitySub = command.identitySub().trim();
        if (command.usesPersonnelCommand()) validation.validate(command, CreateUserCommandDTO.Personnel.class);
        var status = command.status() == null ? UserStatusEnum.ACTIVE : command.status();
        Instant now = databaseClock.transactionNow();
        IdempotencyClaimVO claim = null;
        if (requestKey != null) {
            if (requestKey.isBlank() || requestKey.length() > 128) throw new IllegalArgumentException("invalid idempotency key");
            // Serialize the same logical receipt before claiming; concurrent callers can read the committed receipt.
            entityManager.createNativeQuery("select pg_advisory_xact_lock(hashtextextended(:scope, 0))")
                    .setParameter("scope", "jianshen:iam:create:" + tenantId + ':' + actorId + ':' + requestKey)
                    .getSingleResult();
            claim = idempotency.claim(new IdempotencyCommandDTO(Long.toString(tenantId), "USER", actorId,
                    "IAM_MEMBER_CREATE", requestKey, canonical(command, status, identitySub),
                    now.plus(CREATE_RECEIPT_TTL), now));
            if (claim.outcome() == IdempotencyOutcomeEnum.REPLAY) {
                long savedId = Long.parseLong(claim.resourceId());
                return command.usesPersonnelCommand() ? personnelQuery.findOne(tenantId, savedId)
                        : view(require(tenantId, savedId, false));
            }
        }
        memberships.requireActive(tenantId.toString(), identitySub);
        requireAvailable(tenantId, identitySub, null);
        UserPO user = new UserPO(SnowflakeIdGenerator.nextLongId(), tenantId, identitySub, status, actorId, now);
        if (command.usesPersonnelCommand()) {
            user.initializeProfile(command.realName(), command.displayName(), command.email(), command.gender());
        }
        try {
            entityManager.persist(user);
            entityManager.flush();
            entityManager.refresh(user);
            if (command.usesPersonnelCommand()) {
                personnel.replacePlacement(tenantId, user.getId(), Long.parseLong(command.companyId()),
                        Long.parseLong(command.departmentId()), optionalId(command.positionId()), actorId, now);
            }
            var result = command.usesPersonnelCommand() ? personnelQuery.findOne(tenantId, user.getId()) : view(user);
            if (claim != null) idempotency.complete(claim.recordId(), "USER", user.getId().toString(), 200, "USER:" + user.getId(), now);
            return result;
        } catch (RuntimeException error) {
            throw EmployeeNumberRuleRepository.translate(error);
        }
    }

    @Transactional
    public UserDirectoryVO update(Long tenantId, Long userId, @Valid UpdateUserCommandDTO command, String actorId) {
        return rebind(tenantId, userId, command, actorId, false);
    }

    @Transactional
    public UserDirectoryVO updateLoginAccount(Long tenantId, Long userId, @Valid UpdateUserCommandDTO command, String actorId) {
        rebind(tenantId, userId, command, actorId, true);
        return personnelQuery.findOne(tenantId, userId);
    }

    private UserDirectoryVO rebind(Long tenantId, Long userId, UpdateUserCommandDTO command, String actorId, boolean requireActive) {
        String identitySub = command.identitySub().trim();
        if (requireActive || require(tenantId, userId, false).getStatus() == UserStatusEnum.ACTIVE) {
            memberships.requireActive(tenantId.toString(), identitySub);
        }
        UserPO user = require(tenantId, userId, true);
        if (user.getAuthVersion() != command.expectedAuthVersion()) throw new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
        if (user.getStatus() == UserStatusEnum.ARCHIVED) throw new Rbac3RuleViolation("INVALID_STATE_TRANSITION");
        if (user.getIdentitySub().equals(identitySub)) return view(user);

        requireAvailable(tenantId, identitySub, userId);
        user.updateIdentitySub(identitySub, command.expectedAuthVersion(), actorId, databaseClock.transactionNow());
        flush();
        return view(user);
    }

    @Transactional
    public UserDirectoryVO updateProfile(Long tenantId, Long userId, @Valid UpdateUserProfileDTO command, String actorId) {
        UserPO user = require(tenantId, userId, true);
        if (user.getStatus() == UserStatusEnum.ARCHIVED) throw new Rbac3RuleViolation("INVALID_STATE_TRANSITION");
        Instant now = databaseClock.transactionNow();
        user.updateProfile(command.getRealName(),
                command.isDisplayNameSupplied() ? command.getDisplayName() : user.getDisplayName(),
                command.isEmailSupplied() ? command.getEmail() : user.getEmail(),
                command.isGenderSupplied() ? command.getGender() : user.getGender(),
                command.getExpectedAuthVersion(), actorId, now);
        personnel.replacePlacement(tenantId, userId, Long.parseLong(command.getCompanyId()),
                Long.parseLong(command.getDepartmentId()), optionalId(command.getPositionId()), actorId, now);
        flush();
        return personnelQuery.findOne(tenantId, userId);
    }

    @Transactional
    public void delete(Long tenantId, Long userId, long expectedAuthVersion, String actorId) {
        UserPO user = require(tenantId, userId, true);
        if (user.getAuthVersion() != expectedAuthVersion) throw new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
        user.changeStatus(UserStatusEnum.ARCHIVED, "user archived", expectedAuthVersion,
                actorId, databaseClock.transactionNow());
    }

    private void requireAvailable(Long tenantId, String identitySub, Long userId) {
        if (personnel.findMemberBySubject(tenantId, identitySub)
                .filter(member -> !Objects.equals(member.getId(), userId)).isPresent()) {
            throw new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
        }
    }

    private UserPO require(Long tenantId, Long userId, boolean lock) {
        UserPO user = lock ? entityManager.find(UserPO.class, userId, LockModeType.PESSIMISTIC_WRITE)
                : entityManager.find(UserPO.class, userId);
        if (user == null || !tenantId.equals(user.getTenantId())) throw new Rbac3RuleViolation("RESOURCE_NOT_FOUND");
        return user;
    }

    private void flush() {
        try {
            entityManager.flush();
        } catch (RuntimeException error) {
            throw EmployeeNumberRuleRepository.translate(error);
        }
    }

    private static UserDirectoryVO view(UserPO user) {
        return new UserDirectoryVO(user.getId().toString(), user.getIdentitySub(),
                user.getStatus().name(), user.getAuthVersion(), user.getEmployeeNo(), user.getRealName());
    }

    private static Long optionalId(String value) {
        return value == null ? null : Long.valueOf(value);
    }

    private static String canonical(CreateUserCommandDTO command, UserStatusEnum status, String identitySub) {
        var result = new StringBuilder();
        for (String field : new String[]{identitySub, status.name(), command.realName(), command.displayName(),
                command.email(), command.gender(), command.companyId(), command.departmentId(), command.positionId()}) {
            if (field == null) result.append("-1:");
            else result.append(field.length()).append(':').append(field);
        }
        return result.toString();
    }
}

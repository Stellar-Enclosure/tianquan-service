package top.egon.cola.platform.tianquan.shoubing.admin.identity.repository;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.postgresql.util.PSQLException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.component.common.mybatis.autoconfigure.EgonColaMybatisPlusProperties;
import top.egon.cola.component.common.mybatis.business.EgonColaUserIdProvider;
import top.egon.cola.component.common.mybatis.extension.EgonColaRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.dao.IdentityUserDAO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.command.IdentityProfilePatchCommand;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.converter.IdentityProfileDetailsConverter;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.converter.IdentityUserConverter;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.enums.IdentityProfileGenderEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.po.IdentityUserPO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.vo.IdentityProfileDetailsVO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityDirectoryContext;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.support.OAuthTransactionFences;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUser;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

@Repository("identityUserRepository")
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
public class IdentityUserRepository extends EgonColaRepository<IdentityUserDAO, IdentityUserPO> {

    @Getter
    @Qualifier("identityUserDAO")
    private final IdentityUserDAO baseMapper;
    @Getter(AccessLevel.PROTECTED)
    @Qualifier("egon.cola.component.mybatis-plus-top.egon.cola.component.common.mybatis.autoconfigure.EgonColaMybatisPlusProperties")
    private final EgonColaMybatisPlusProperties properties;
    @Qualifier("identityUserConverterImpl")
    private final IdentityUserConverter converter;
    @Qualifier("identityProfileDetailsConverterImpl")
    private final IdentityProfileDetailsConverter profileConverter;
    @Qualifier("identityDirectoryContext")
    private final IdentityDirectoryContext directoryContext;
    @Qualifier("egonColaMdcUserIdProvider")
    private final EgonColaUserIdProvider userIdProvider;
    @Qualifier("egonColaMybatisPlusClock")
    private final Clock clock;
    @Transactional(readOnly = true)
    public Optional<IdentityUser> findByNormalizedUsername(
            @NotBlank @Size(max = 128) String normalizedUsername) {
        String value = required(normalizedUsername, "normalizedUsername");
        return directoryContext.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(baseMapper.selectByNormalizedUsername(
                                directoryContext.directoryPartitionId(), value))
                        .map(converter::toTarget));
    }

    @Transactional(readOnly = true)
    public Optional<IdentityUser> findByIdentitySub(@NotBlank @Size(max = 64) String identitySub) {
        String value = required(identitySub, "identitySub");
        IdentityUser written = OAuthTransactionFences.identityUser(directoryContext.directoryPartitionId(), value);
        if (written != null) return Optional.of(written);
        return directoryContext.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(baseMapper.selectByExternalKey(
                                directoryContext.directoryPartitionId(), value))
                        .map(converter::toTarget));
    }

    @Transactional
    public Optional<IdentityUser> findByIdentitySubForUpdate(@NotBlank @Size(max = 64) String identitySub) {
        String value = required(identitySub, "identitySub");
        return directoryContext.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(baseMapper.selectForUpdate(directoryContext.directoryPartitionId(), value))
                        .map(converter::toTarget));
    }

    @Transactional(readOnly = true)
    public List<IdentityUser> listOrderedByNormalizedUsernameAndSubject() {
        return directoryContext.withPlatformDirectoryPartition(() -> baseMapper
                .selectDirectory(directoryContext.directoryPartitionId()).stream()
                .map(converter::toTarget)
                .toList());
    }

    @Transactional(readOnly = true)
    public List<IdentityProfileDetailsVO> listDetails() {
        return directoryContext.withPlatformDirectoryPartition(() -> baseMapper
                .selectDirectory(directoryContext.directoryPartitionId()).stream()
                .sorted(Comparator.comparing(IdentityUserPO::getUsernameNormalized))
                .map(profileConverter::toTarget)
                .toList());
    }

    @Transactional(readOnly = true)
    public Optional<IdentityProfileDetailsVO> findDetails(@NotBlank @Size(max = 64) String subject) {
        return directoryContext.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(baseMapper.selectByExternalKey(directoryContext.directoryPartitionId(), subject))
                        .map(profileConverter::toTarget));
    }

    @Transactional(readOnly = true)
    public Optional<IdentityProfileDetailsVO> findTenantProfileByMobile(
            @NotBlank @Size(max = 19) String tenantId, @NotBlank @Size(max = 16) String mobile) {
        return directoryContext.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(baseMapper.selectTenantProfileByMobile(
                        directoryContext.directoryPartitionId(), tenantId, mobile)).map(profileConverter::toTarget));
    }

    @Transactional(readOnly = true)
    public List<IdentityProfileDetailsVO> findTenantProfiles(
            @NotBlank @Size(max = 19) String tenantId,
            @NotNull @Size(min = 1, max = 100) List<@NotBlank @Size(max = 64) String> subjects) {
        return directoryContext.withPlatformDirectoryPartition(() ->
                profileConverter.toTargetList(baseMapper.selectTenantProfilesBySubject(
                        directoryContext.directoryPartitionId(), tenantId, subjects)));
    }

    @Transactional(readOnly = true)
    public List<String> searchTenantSubjects(
            @NotBlank @Size(max = 19) String tenantId,
            @NotBlank @Size(max = 200) String query,
            @NotNull @Size(max = 64) String afterSubject,
            @Positive @Max(501) int limit) {
        String queryPattern = "%" + query.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%";
        return directoryContext.withPlatformDirectoryPartition(() ->
                baseMapper.searchTenantSubjects(directoryContext.directoryPartitionId(), tenantId, queryPattern,
                        afterSubject, limit));
    }

    @Transactional
    public IdentityUser save(@NotNull IdentityUser user, @PositiveOrZero long expectedVersion) {
        IdentityUser saved = converter.toTarget(persist(user, expectedVersion, null));
        OAuthTransactionFences.identityUserWritten(directoryContext.directoryPartitionId(), saved);
        return saved;
    }

    @Transactional
    public IdentityProfileDetailsVO saveWithProfile(@NotNull IdentityUser user, @PositiveOrZero long expectedVersion,
            @NotNull @Valid IdentityProfilePatchCommand patch) {
        try {
            IdentityUserPO saved = persist(user, expectedVersion, patch);
            OAuthTransactionFences.identityUserWritten(directoryContext.directoryPartitionId(), converter.toTarget(saved));
            return profileConverter.toTarget(saved);
        } catch (DataIntegrityViolationException failure) {
            if (isMobileConflict(failure)) {
                // The original PostgreSQL detail can contain the phone number.
                throw new IllegalStateException("identity mobile already exists");
            }
            throw failure;
        }
    }

    private IdentityUserPO persist(IdentityUser user, long expectedVersion, IdentityProfilePatchCommand patch) {
        Objects.requireNonNull(user, "user");
        return directoryContext.withPlatformDirectoryPartition(() -> {
            Long partitionId = directoryContext.directoryPartitionId();
            IdentityUserPO current = baseMapper.selectByExternalKey(partitionId, user.id());
            if (current == null) {
                if (expectedVersion != 0L || user.version() != 0L) {
                    throw new org.springframework.dao.TransientDataAccessResourceException("identity user is not yet visible");
                }
                requireNewVersion(user.id(), user.version(), expectedVersion);
                IdentityUserPO inserted = converter.toSource(user);
                if (patch != null) {
                    applyProfile(inserted, inserted, patch);
                }
                if (!super.save(inserted)) {
                    throw new IllegalStateException("IDENTITY_USER_INSERT_NOT_APPLIED");
                }
                return inserted;
            }

            requireExpectedVersion(user.id(), current.getVersion(), expectedVersion, user.version());
            IdentityUserPO update = converter.toSource(user);
            update.setId(current.getId());
            update.setTenantId(partitionId);
            update.setVersion(user.version());
            update.setUpdateUserId(userIdProvider.currentUserId());
            update.setUpdateTime(clock.instant().truncatedTo(ChronoUnit.MICROS));
            int affected;
            if (patch == null) {
                affected = baseMapper.updateExpectedVersion(partitionId, update, expectedVersion);
            } else {
                applyProfile(update, current, patch);
                affected = baseMapper.updateExpectedVersionWithProfile(partitionId, update, expectedVersion);
            }
            if (affected != 1) {
                throw stale(user.id(), expectedVersion, current.getVersion());
            }
            return update;
        });
    }

    private static void applyProfile(IdentityUserPO update, IdentityUserPO current, IdentityProfilePatchCommand patch) {
        update.setMobile(patched(current.getMobile(), patch.mobile()));
        update.setEmail(patched(current.getEmail(), patch.email()));
        update.setAvatarUrl(patched(current.getAvatarUrl(), patch.avatarUrl()));
        String previousGender = current.getGender() == null ? null : current.getGender().getCode();
        String gender = patched(previousGender, patch.gender());
        update.setGender(gender == null ? null : IdentityProfileGenderEnum.valueOf(gender));
    }

    private static String patched(String current, String patch) {
        return patch == null ? current : patch.isEmpty() ? null : patch;
    }

    private static boolean isMobileConflict(DataIntegrityViolationException failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof PSQLException postgres && "23505".equals(postgres.getSQLState())
                    && postgres.getServerErrorMessage() != null) {
                String constraint = postgres.getServerErrorMessage().getConstraint();
                return "uk_oauth_identity_user_mobile_active".equals(constraint)
                        || "uk_oauth_identity_user_mobile_life".equals(constraint);
            }
        }
        return false;
    }

    private static void requireNewVersion(String identitySub, long newVersion, long expectedVersion) {
        if (expectedVersion != 0L || newVersion != 0L) {
            throw stale(identitySub, expectedVersion, -1L);
        }
    }

    private static void requireExpectedVersion(
            String identitySub,
            long actualVersion,
            long expectedVersion,
            long newVersion) {
        if (actualVersion != expectedVersion || newVersion != Math.addExact(expectedVersion, 1L)) {
            throw stale(identitySub, expectedVersion, actualVersion);
        }
    }

    private static OptimisticLockingFailureException stale(
            String identitySub,
            long expectedVersion,
            long actualVersion) {
        return new OptimisticLockingFailureException(
                "identity " + identitySub + " expected version " + expectedVersion + " but was " + actualVersion);
    }

    private static String required(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required");
        }
        return value.trim();
    }
}

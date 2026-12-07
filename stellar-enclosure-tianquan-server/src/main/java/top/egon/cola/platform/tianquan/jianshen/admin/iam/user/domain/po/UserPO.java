package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.enums.UserStatusEnum;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.po.TenantScopedPO;

import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.Instant;
import java.util.Objects;

/**
 * RBAC tenant member, including overrides for its local personnel directory.
 * Global account data and credentials are owned by Tianquan-Shoubing.
 */
@Entity(name = "UserEntity")
@Table(name = "rbac3_user")
public class UserPO extends TenantScopedPO {

    @Id
    private Long id;

    @Column(name = "identity_sub", nullable = false, length = 200)
    private String identitySub;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private UserStatusEnum status;

    @Column(name = "auth_version", nullable = false)
    private long authVersion;

    @Column(name = "employee_no", nullable = false, length = 16, insertable = false, updatable = false)
    private String employeeNo;

    @Column(name = "real_name", length = 128)
    private String realName;

    @Column(name = "display_name", length = 128)
    private String displayName;

    @Column(length = 254)
    private String email;

    @Column(length = 16)
    private String gender;

    public String getEmployeeNo() { return employeeNo; }
    public String getRealName() { return realName; }
    public String getDisplayName() { return displayName; }
    public String getEmail() { return email; }
    public String getGender() { return gender; }

    public void updateProfile(String realName, String displayName, String email, String gender,
                              long expectedAuthVersion, String actorId, Instant now) {
        if (authVersion != expectedAuthVersion) {
            throw new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
        }
        applyProfile(realName, displayName, email, gender);
        incrementAuthVersion(actorId, now);
    }

    public void initializeProfile(String realName, String displayName, String email, String gender) {
        if (employeeNo != null || this.realName != null) {
            throw new Rbac3RuleViolation("INVALID_STATE_TRANSITION");
        }
        applyProfile(realName, displayName, email, gender);
    }

    private void applyProfile(String realName, String displayName, String email, String gender) {
        this.realName = required(realName, "realName");
        this.displayName = optionalProfileValue(displayName);
        this.email = optionalProfileValue(email);
        this.gender = optionalProfileValue(gender);
    }

    private static String optionalProfileValue(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    protected UserPO() {
    }

    public UserPO(
            Long id,
            Long tenantId,
            String identitySub,
            UserStatusEnum status,
            String actorId,
            Instant now) {
        this.id = Objects.requireNonNull(id, "id");
        setTenantId(Objects.requireNonNull(tenantId, "tenantId"));
        this.identitySub = required(identitySub, "identitySub");
        this.status = Objects.requireNonNull(status, "status");
        markCreated(actorId, now);
    }

    public Long getId() {
        return id;
    }

    public String getIdentitySub() {
        return identitySub;
    }

    public UserStatusEnum getStatus() {
        return status;
    }

    public long getAuthVersion() {
        return authVersion;
    }

    public void changeStatus(
            UserStatusEnum nextStatus,
            String reason,
            String actorId,
            Instant now) {
        Objects.requireNonNull(nextStatus, "nextStatus");
        required(reason, "reason");
        if (status == UserStatusEnum.ARCHIVED) {
            throw new IllegalStateException("archived user is terminal");
        }
        status = nextStatus;
        authVersion = Math.incrementExact(authVersion);
        markUpdated(actorId, now);
    }

    public void changeStatus(
            UserStatusEnum nextStatus,
            String reason,
            long expectedAuthVersion,
            String actorId,
            Instant now) {
        if (authVersion != expectedAuthVersion) {
            throw new IllegalStateException("user authorization version conflict");
        }
        changeStatus(nextStatus, reason, actorId, now);
    }

    /**
     * Applies an external directory change without copying directory profile
     * fields into RBAC. Only authorization-relevant changes advance the local
     * version used by authorization snapshots.
     */
    public void applyAuthorizationChange(
            boolean authorizationChanged,
            String actorId,
            Instant now) {
        if (authorizationChanged) {
            incrementAuthVersion(actorId, now);
        } else {
            markUpdated(actorId, now);
        }
    }

    public long advanceAuthorizationVersion(
            long expectedVersion,
            String actorId,
            Instant now) {
        if (authVersion != expectedVersion) {
            throw new IllegalStateException("user authorization version conflict");
        }
        return incrementAuthVersion(actorId, now);
    }

    public long incrementAuthVersion(String actorId, Instant now) {
        authVersion = Math.incrementExact(authVersion);
        markUpdated(actorId, now);
        return authVersion;
    }

    public void updateIdentitySub(
            String nextIdentitySub,
            long expectedAuthVersion,
            String actorId,
            Instant now) {
        if (authVersion != expectedAuthVersion) {
            throw new IllegalStateException("user authorization version conflict");
        }
        identitySub = required(nextIdentitySub, "identitySub");
        incrementAuthVersion(actorId, now);
    }

    private static String required(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " is required");
        }
        return value.trim();
    }
}

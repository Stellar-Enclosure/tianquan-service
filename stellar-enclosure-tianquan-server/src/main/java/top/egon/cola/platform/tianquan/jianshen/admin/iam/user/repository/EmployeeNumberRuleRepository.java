package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Positive;
import jakarta.validation.constraints.PositiveOrZero;
import jakarta.validation.constraints.Size;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.EmployeeNumberRuleCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.EmployeeNumberRuleVO;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.sql.SQLException;
import java.time.LocalDate;

public interface EmployeeNumberRuleRepository {
    EmployeeNumberRuleVO preview(@Positive long tenantId,
                                       @Size(max = 48) @Pattern(regexp = EmployeeNumberRuleCommandDTO.PREFIX_PATTERN) String prefix,
                                       @Min(1) @Max(16) Integer digits, @NotNull LocalDate date);

    EmployeeNumberRuleVO change(@Positive long tenantId,
                                      @NotNull @Size(max = 48) @Pattern(regexp = EmployeeNumberRuleCommandDTO.PREFIX_PATTERN) String prefix,
                                      @Min(1) @Max(16) int digits, @PositiveOrZero long version, @NotNull LocalDate date);

    static RuntimeException translate(RuntimeException error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SQLException sql) {
                if ("22003".equals(sql.getSQLState())) return new Rbac3RuleViolation("INVALID_STATE_TRANSITION");
                if ("22023".equals(sql.getSQLState()) || "23514".equals(sql.getSQLState())) {
                    return new Rbac3RuleViolation("REQUEST_INVALID");
                }
                if ("23505".equals(sql.getSQLState())) return new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
            }
        }
        return error;
    }
}

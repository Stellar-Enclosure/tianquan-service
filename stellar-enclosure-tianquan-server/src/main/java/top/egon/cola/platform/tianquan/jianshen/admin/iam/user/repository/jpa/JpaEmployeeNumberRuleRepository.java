package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.jpa;

import jakarta.persistence.EntityManager;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.EmployeeNumberRuleRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.EmployeeNumberRuleVO;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.time.LocalDate;

@Slf4j
@Repository("jpaEmployeeNumberRuleRepository")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
public class JpaEmployeeNumberRuleRepository implements EmployeeNumberRuleRepository {
    @Qualifier("jpaSharedEM_entityManagerFactory")
    private final EntityManager entityManager;

    @Transactional(readOnly = true)
    @Override
    public EmployeeNumberRuleVO preview(long tenantId,
                                       String prefix,
                                       Integer digits, LocalDate date) {
        return execute("""
                select prefix_rule, sequence_digits, rule_version, preview_employee_no
                from jianshen_iam.preview_employee_number(:tenant, cast(:prefix as varchar), cast(:digits as integer), :date)
                """, tenantId, prefix, digits, null, date);
    }

    @Transactional
    @Override
    public EmployeeNumberRuleVO change(long tenantId,
                                      String prefix,
                                      int digits, long version, LocalDate date) {
        return execute("""
                select prefix_rule, sequence_digits, rule_version, preview_employee_no
                from jianshen_iam.change_employee_number_rule(:tenant, cast(:prefix as varchar), :digits, :version, :date)
                """, tenantId, prefix, digits, version, date);
    }

    private EmployeeNumberRuleVO execute(String sql, long tenantId, String prefix, Integer digits, Long version, LocalDate date) {
        try {
            var query = entityManager.createNativeQuery(sql, Object[].class)
                    .setParameter("tenant", tenantId).setParameter("prefix", prefix)
                    .setParameter("digits", digits).setParameter("date", date);
            if (version != null) {
                query.setParameter("version", version);
            }
            var rows = query.getResultList();
            if (rows.isEmpty()) {
                throw new Rbac3RuleViolation("RESOURCE_VERSION_CONFLICT");
            }
            Object[] row = (Object[]) rows.getFirst();
            String preview = (String) row[3];
            return new EmployeeNumberRuleVO((String) row[0], ((Number) row[1]).intValue(),
                    ((Number) row[2]).longValue(), preview, preview == null ? 0 : preview.length(), "UTC");
        } catch (RuntimeException error) {
            throw EmployeeNumberRuleRepository.translate(error);
        }
    }

}

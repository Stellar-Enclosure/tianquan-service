package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.EmployeeNumberRuleCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.EmployeeNumberRuleVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.EmployeeNumberRuleRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;

import java.time.LocalDate;
import java.time.ZoneOffset;

@Slf4j
@Service("employeeNumberRuleService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
public class EmployeeNumberRuleService {
    @Qualifier("jpaEmployeeNumberRuleRepository")
    private final EmployeeNumberRuleRepository repository;
    @Qualifier("jpaDatabaseClock")
    private final DatabaseClock clock;

    @Transactional(readOnly = true)
    public EmployeeNumberRuleVO read(@Positive long tenantId) {
        return repository.preview(tenantId, null, null, date());
    }

    @Transactional(readOnly = true)
    public EmployeeNumberRuleVO preview(@Positive long tenantId, @NotNull @Valid EmployeeNumberRuleCommandDTO command) {
        return repository.preview(tenantId, command.prefixRule(), command.sequenceDigits(), date());
    }

    @Transactional
    @Validated({jakarta.validation.groups.Default.class, EmployeeNumberRuleCommandDTO.Update.class})
    public EmployeeNumberRuleVO update(@Positive long tenantId, @NotNull @Valid EmployeeNumberRuleCommandDTO command) {
        return repository.change(tenantId, command.prefixRule(), command.sequenceDigits(), command.expectedVersion(), date());
    }

    private LocalDate date() {
        return LocalDate.ofInstant(clock.transactionNow(), ZoneOffset.UTC);
    }
}

package top.egon.cola.platform.tianquan.starter;

import jakarta.validation.Validator;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import top.egon.cola.component.common.core.validation.ValidationUtils;

@SpringBootApplication(scanBasePackages = "top.egon.cola.platform.tianquan")
public class TianquanApplication {

    @Bean("tianquanPrimaryValidationUtils")
    @Primary
    ValidationUtils tianquanPrimaryValidationUtils(Validator validator) {
        return new ValidationUtils(validator);
    }

    public static void main(String[] args) {
        SpringApplication.run(TianquanApplication.class, args);
    }
}

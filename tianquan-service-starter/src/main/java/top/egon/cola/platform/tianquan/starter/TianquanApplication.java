package top.egon.cola.platform.tianquan.starter;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

@SpringBootApplication(scanBasePackages = "top.egon.cola.platform.tianquan")
public class TianquanApplication {

    public static void main(String[] args) {
        SpringApplication.run(TianquanApplication.class, args);
    }
}

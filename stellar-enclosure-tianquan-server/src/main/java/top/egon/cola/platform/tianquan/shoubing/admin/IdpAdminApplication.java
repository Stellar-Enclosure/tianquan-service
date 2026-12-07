package top.egon.cola.platform.tianquan.shoubing.admin;

import top.egon.cola.platform.tianquan.server.TianquanApplication;

/**
 * Legacy entry-point delegate retained for CLI and {@code @MapperScan(basePackageClasses = ...)} compatibility.
 * Unified Spring Boot bootstrapping is owned by {@link TianquanApplication}.
 */
public class IdpAdminApplication {

    public static void main(String[] args) {
        TianquanApplication.main(args);
    }
}

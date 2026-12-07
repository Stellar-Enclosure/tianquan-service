package top.egon.cola.platform.tianquan.jianshen.admin;

import top.egon.cola.platform.tianquan.server.TianquanApplication;

import java.util.Map;

/**
 * Legacy RBAC3 admin entry-point helper retained for CLI delegation and package-anchor compatibility.
 * Unified Spring Boot bootstrapping is owned by {@link TianquanApplication}.
 */
@lombok.extern.slf4j.Slf4j
public class Rbac3AdminApplication {

    public static void main(String[] args) {
        TianquanApplication.main(args);
    }

    public static boolean isBootstrapCommand(String[] args) {
        return args.length > 0 && "bootstrap-platform-admin".equals(args[0]);
    }

    public static Map<String, Object> bootstrapRuntimeProperties() {
        return Map.of(
                "egon.cola.component.tianshu.enabled", false,
                "egon.cola.component.yuheng.reporting.enabled", false,
                "egon.cola.component.tianshu.delivery.enabled", false,
                "egon.tianquan-jianshen.logical-catalog.enabled", false,
                "egon.cola.component.transactional-outbox.polling.enabled", false,
                "management.endpoint.health.validate-group-membership", false);
    }
}

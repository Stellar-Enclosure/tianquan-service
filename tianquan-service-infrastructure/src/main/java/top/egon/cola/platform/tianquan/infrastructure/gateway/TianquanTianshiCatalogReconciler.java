package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.stereotype.Component;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;

/**
 * Ensures the Tianshi (zongren, bodu, liesi) application catalog, roles, and control subscriptions
 * converge idempotently on startup even when Flyway is disabled in ShardingSphere runtime environments,
 * executing before Cilium Gateway HTTPRoute startup reconciliation.
 */
@Component
public class TianquanTianshiCatalogReconciler {

    private static final Logger log = LoggerFactory.getLogger(TianquanTianshiCatalogReconciler.class);
    private static final String V12_RESOURCE = "db/migration/tianquan/V12__tianshi_apps_catalog_and_user_boundary.sql";
    private static final String V14_RESOURCE = "db/migration/tianquan/V14__tianshu_menu_and_catalog_refinement.sql";
    private static final String V15_RESOURCE = "db/migration/tianquan/V15__chuanshe_message_center_catalog.sql";

    private final DataSource dataSource;
    private final boolean enabled;

    public TianquanTianshiCatalogReconciler(
            DataSource dataSource,
            @Value("${tianquan.catalog.reconcile-tianshi-on-startup:true}") boolean enabled
    ) {
        this.dataSource = dataSource;
        this.enabled = enabled;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public void reconcileOnStartup() {
        if (!enabled) {
            return;
        }
        try {
            ResourceDatabasePopulator populator = new ResourceDatabasePopulator();
            populator.setSqlScriptEncoding(StandardCharsets.UTF_8.name());
            populator.setContinueOnError(false);
            populator.addScript(new ClassPathResource(V12_RESOURCE));
            populator.addScript(new ClassPathResource(V14_RESOURCE));
            populator.addScript(new ClassPathResource(V15_RESOURCE));
            populator.execute(dataSource);
            log.info("Converged Tianshi, Tianshu, and Chuanshe catalog and menu refinements on startup");
        } catch (Exception ex) {
            log.warn("Startup catalog reconciliation skipped or failed: {}", ex.getMessage());
        }
    }
}

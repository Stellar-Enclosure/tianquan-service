package top.egon.cola.platform.tianquan.server.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Dual-schema Flyway configuration properties for the unified Tianquan server.
 */
@ConfigurationProperties("egon.tianquan.flyway")
public class TianquanFlywayProperties {

    /** Enables dual-schema Flyway configuration on the shared DataSource. */
    private boolean enabled;

    /** Runs both schema migrations automatically on startup when enabled. */
    private boolean migrateOnStartup = true;

    /** Whether Flyway should baseline non-empty schemas automatically. */
    private boolean baselineOnMigrate = true;

    /** Identity (IdP) schema name. */
    private String idpSchema = "idp";

    /** RBAC3 authorization schema name. */
    private String rbac3Schema = "rbac3";

    /** Flyway history table for the IdP schema. */
    private String idpHistoryTable = "flyway_schema_history_idp";

    /** Flyway history table for the RBAC3 schema. */
    private String rbac3HistoryTable = "flyway_schema_history_rbac3";

    /** Flyway migration locations for the IdP schema. */
    private String idpLocation = "classpath:db/migration/idp";

    /** Flyway migration locations for the RBAC3 schema. */
    private String rbac3Location = "classpath:db/migration/rbac3";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public boolean isMigrateOnStartup() {
        return migrateOnStartup;
    }

    public void setMigrateOnStartup(boolean migrateOnStartup) {
        this.migrateOnStartup = migrateOnStartup;
    }

    public boolean isBaselineOnMigrate() {
        return baselineOnMigrate;
    }

    public void setBaselineOnMigrate(boolean baselineOnMigrate) {
        this.baselineOnMigrate = baselineOnMigrate;
    }

    public String getIdpSchema() {
        return idpSchema;
    }

    public void setIdpSchema(String idpSchema) {
        this.idpSchema = idpSchema;
    }

    public String getRbac3Schema() {
        return rbac3Schema;
    }

    public void setRbac3Schema(String rbac3Schema) {
        this.rbac3Schema = rbac3Schema;
    }

    public String getIdpHistoryTable() {
        return idpHistoryTable;
    }

    public void setIdpHistoryTable(String idpHistoryTable) {
        this.idpHistoryTable = idpHistoryTable;
    }

    public String getRbac3HistoryTable() {
        return rbac3HistoryTable;
    }

    public void setRbac3HistoryTable(String rbac3HistoryTable) {
        this.rbac3HistoryTable = rbac3HistoryTable;
    }

    public String getIdpLocation() {
        return idpLocation;
    }

    public void setIdpLocation(String idpLocation) {
        this.idpLocation = idpLocation;
    }

    public String getRbac3Location() {
        return rbac3Location;
    }

    public void setRbac3Location(String rbac3Location) {
        this.rbac3Location = rbac3Location;
    }
}

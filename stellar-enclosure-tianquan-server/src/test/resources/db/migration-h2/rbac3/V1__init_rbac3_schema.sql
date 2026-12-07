CREATE TABLE IF NOT EXISTS rbac3_schema_metadata (
    schema_name VARCHAR(64) PRIMARY KEY,
    owner_module VARCHAR(128) NOT NULL
);
INSERT INTO rbac3_schema_metadata (schema_name, owner_module)
VALUES ('rbac3', 'stellar-enclosure-tianquan-server');

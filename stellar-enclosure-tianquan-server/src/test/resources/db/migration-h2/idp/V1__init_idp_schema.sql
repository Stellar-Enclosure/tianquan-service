CREATE TABLE IF NOT EXISTS idp_schema_metadata (
    schema_name VARCHAR(64) PRIMARY KEY,
    owner_module VARCHAR(128) NOT NULL
);
INSERT INTO idp_schema_metadata (schema_name, owner_module)
VALUES ('idp', 'stellar-enclosure-tianquan-server');

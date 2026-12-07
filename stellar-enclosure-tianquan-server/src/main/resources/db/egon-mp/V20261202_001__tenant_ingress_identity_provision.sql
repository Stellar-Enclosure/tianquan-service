-- Owner identity claims and immutable provisioning results share the identity PRIMARY.
CREATE TABLE oauth_ingress_identity_binding (
    id BIGINT PRIMARY KEY,
    tenant_id BIGINT NOT NULL CHECK (tenant_id > 0),
    version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
    create_time TIMESTAMPTZ(6) NOT NULL,
    create_user_id VARCHAR(128) NOT NULL,
    update_time TIMESTAMPTZ(6) NOT NULL,
    update_user_id VARCHAR(128) NOT NULL,
    deleted_at TIMESTAMP(6),
    environment VARCHAR(32) NOT NULL,
    binding_code VARCHAR(32) NOT NULL,
    host VARCHAR(253) NOT NULL,
    auth_host VARCHAR(253) NOT NULL,
    origin_change_id VARCHAR(36) NOT NULL,
    initiating_caller CHAR(64) NOT NULL CHECK (initiating_caller ~ '^[0-9a-f]{64}$'),
    mode VARCHAR(6) NOT NULL CHECK (mode IN ('create', 'adopt')),
    admin_subject VARCHAR(64),
    identity_tenant_id BIGINT CHECK (identity_tenant_id > 0),
    desired_revision BIGINT NOT NULL CHECK (desired_revision > 0),
    app_facts VARCHAR(24576),
    CONSTRAINT ck_oauth_ingress_binding_mode CHECK ((mode = 'create') = (admin_subject IS NOT NULL)),
    CONSTRAINT ck_oauth_ingress_binding_facts CHECK (app_facts IS NULL OR identity_tenant_id IS NOT NULL),
    CONSTRAINT uk_oauth_ingress_binding_life UNIQUE (tenant_id, environment, binding_code, deleted_at),
    CONSTRAINT uk_oauth_ingress_host_life UNIQUE (tenant_id, host, deleted_at),
    CONSTRAINT uk_oauth_ingress_auth_life UNIQUE (tenant_id, auth_host, deleted_at),
    CONSTRAINT uk_oauth_ingress_tenant_life UNIQUE (tenant_id, identity_tenant_id, deleted_at)
);
CREATE UNIQUE INDEX uk_oauth_ingress_binding_active
    ON oauth_ingress_identity_binding (tenant_id, environment, binding_code) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uk_oauth_ingress_host_active
    ON oauth_ingress_identity_binding (tenant_id, host) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uk_oauth_ingress_auth_active
    ON oauth_ingress_identity_binding (tenant_id, auth_host) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX uk_oauth_ingress_tenant_active
    ON oauth_ingress_identity_binding (tenant_id, identity_tenant_id) WHERE deleted_at IS NULL AND identity_tenant_id IS NOT NULL;

CREATE TABLE oauth_ingress_identity_operation (
    id BIGINT PRIMARY KEY,
    tenant_id BIGINT NOT NULL CHECK (tenant_id > 0),
    version BIGINT NOT NULL DEFAULT 0 CHECK (version = 0),
    create_time TIMESTAMPTZ(6) NOT NULL,
    create_user_id VARCHAR(128) NOT NULL,
    update_time TIMESTAMPTZ(6) NOT NULL,
    update_user_id VARCHAR(128) NOT NULL,
    deleted_at TIMESTAMP(6),
    environment VARCHAR(32) NOT NULL,
    binding_code VARCHAR(32) NOT NULL,
    change_id VARCHAR(36) NOT NULL,
    step VARCHAR(8) NOT NULL CHECK (step IN ('IDENTITY', 'CLIENTS')),
    desired_revision BIGINT NOT NULL CHECK (desired_revision > 0),
    request_digest CHAR(64) NOT NULL CHECK (request_digest ~ '^[0-9a-f]{64}$'),
    command_digest CHAR(64) NOT NULL CHECK (command_digest ~ '^[0-9a-f]{64}$'),
    initiating_caller CHAR(64) NOT NULL CHECK (initiating_caller ~ '^[0-9a-f]{64}$'),
    receipt VARCHAR(24576) NOT NULL CHECK (receipt <> ''),
    CONSTRAINT uk_oauth_ingress_operation_life UNIQUE (tenant_id, environment, binding_code, change_id, step, deleted_at),
    CONSTRAINT ck_oauth_ingress_operation_immutable CHECK (deleted_at IS NULL)
);
CREATE UNIQUE INDEX uk_oauth_ingress_operation_active
    ON oauth_ingress_identity_operation (tenant_id, environment, binding_code, change_id, step) WHERE deleted_at IS NULL;

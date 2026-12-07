ALTER TABLE oauth_identity_user
    ADD COLUMN mobile VARCHAR(16),
    ADD COLUMN email VARCHAR(254),
    ADD COLUMN avatar_url VARCHAR(2048),
    ADD COLUMN gender VARCHAR(16),
    ADD CONSTRAINT ck_oauth_identity_user_mobile_e164 CHECK (mobile ~ '^[+][1-9][0-9]{1,14}$'),
    ADD CONSTRAINT ck_oauth_identity_user_gender CHECK (gender IN ('MALE', 'FEMALE', 'UNDISCLOSED'));

CREATE UNIQUE INDEX uk_oauth_identity_user_mobile_life
    ON oauth_identity_user (tenant_id, mobile, deleted_at)
    WHERE mobile IS NOT NULL;

CREATE UNIQUE INDEX uk_oauth_identity_user_mobile_active
    ON oauth_identity_user (tenant_id, mobile)
    WHERE deleted_at IS NULL AND mobile IS NOT NULL;

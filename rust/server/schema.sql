-- PostgreSQL DDL from server.app.models.Base with the additive upgrades in server.app.db.

SET LOCAL statement_timeout = 0;

SELECT pg_advisory_xact_lock(739102847112);

CREATE TABLE IF NOT EXISTS api_keys (
    id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    token_hash VARCHAR(128) NOT NULL,
    role VARCHAR(32) NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_used_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    UNIQUE (token_hash)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id VARCHAR(36) NOT NULL,
    actor VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64),
    detail JSON NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS groups (
    id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    PRIMARY KEY (id),
    UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS integrations (
    id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    client_id VARCHAR(64) NOT NULL,
    secret VARCHAR(128) NOT NULL,
    system_type VARCHAR(64) NOT NULL,
    principal_username VARCHAR(128),
    approver_username VARCHAR(128),
    system_name VARCHAR(128),
    fail_mode VARCHAR(16),
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS policies (
    id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    description TEXT,
    subject_type VARCHAR(32) NOT NULL,
    subject_id VARCHAR(36),
    subject_key VARCHAR(64) NOT NULL,
    fail_mode VARCHAR(16),
    auth_ttl_seconds INTEGER,
    push_retry_count INTEGER,
    require_biometric BOOLEAN,
    trusted_session_window_seconds INTEGER,
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_policy_subject UNIQUE (subject_type, subject_key),
    UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS roles (
    id VARCHAR(36) NOT NULL,
    name VARCHAR(64) NOT NULL,
    description TEXT,
    permissions JSON NOT NULL,
    built_in BOOLEAN NOT NULL,
    enabled BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS settings (
    key VARCHAR(128) NOT NULL,
    value JSON NOT NULL,
    PRIMARY KEY (key)
);

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) NOT NULL,
    username VARCHAR(128) NOT NULL,
    display_name VARCHAR(255),
    fail_mode VARCHAR(16),
    totp_secret VARCHAR(64),
    totp_last_used_step INTEGER,
    locked BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE TABLE IF NOT EXISTS auth_requests (
    id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    approver_user_id VARCHAR(36),
    integration_id VARCHAR(36) NOT NULL,
    username VARCHAR(128) NOT NULL,
    system VARCHAR(128) NOT NULL,
    pam_service VARCHAR(64) NOT NULL,
    source_ip VARCHAR(64),
    status VARCHAR(32) NOT NULL,
    factor VARCHAR(32) NOT NULL,
    fail_mode_effective VARCHAR(16) NOT NULL,
    detail JSON NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    decided_at TIMESTAMP WITH TIME ZONE,
    consumed_at TIMESTAMP WITH TIME ZONE,
    approved_by_device_id VARCHAR(36),
    PRIMARY KEY (id),
    FOREIGN KEY(user_id) REFERENCES users (id),
    FOREIGN KEY(approver_user_id) REFERENCES users (id),
    FOREIGN KEY(integration_id) REFERENCES integrations (id)
);

CREATE TABLE IF NOT EXISTS backup_codes (
    id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    code_hash VARCHAR(128) NOT NULL,
    used_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY(user_id) REFERENCES users (id),
    UNIQUE (code_hash)
);

CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    name VARCHAR(128) NOT NULL,
    kind VARCHAR(32) NOT NULL,
    key_type VARCHAR(32) DEFAULT 'ed25519' NOT NULL,
    public_key TEXT,
    push_token TEXT,
    enrollment_token_hash VARCHAR(128),
    enrollment_expires_at TIMESTAMP WITH TIME ZONE,
    revoked BOOLEAN NOT NULL,
    require_biometric BOOLEAN NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    enrolled_at TIMESTAMP WITH TIME ZONE,
    PRIMARY KEY (id),
    FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE TABLE IF NOT EXISTS nonces (
    id SERIAL NOT NULL,
    integration_id VARCHAR(36) NOT NULL,
    nonce VARCHAR(128) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_integration_nonce UNIQUE (integration_id, nonce),
    FOREIGN KEY(integration_id) REFERENCES integrations (id)
);

CREATE TABLE IF NOT EXISTS provisioned_integrations (
    system_name VARCHAR(128) NOT NULL,
    integration_id VARCHAR(36) NOT NULL,
    api_key_id VARCHAR(36) NOT NULL,
    PRIMARY KEY (system_name),
    UNIQUE (integration_id),
    FOREIGN KEY(integration_id) REFERENCES integrations (id),
    FOREIGN KEY(api_key_id) REFERENCES api_keys (id)
);

CREATE TABLE IF NOT EXISTS provisioner_scopes (
    api_key_id VARCHAR(36) NOT NULL,
    principal_username VARCHAR(128) NOT NULL,
    approver_username VARCHAR(128) NOT NULL,
    systems JSON NOT NULL,
    PRIMARY KEY (api_key_id),
    FOREIGN KEY(api_key_id) REFERENCES api_keys (id)
);

CREATE TABLE IF NOT EXISTS user_groups (
    id SERIAL NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    group_id VARCHAR(36) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_user_group UNIQUE (user_id, group_id),
    FOREIGN KEY(user_id) REFERENCES users (id),
    FOREIGN KEY(group_id) REFERENCES groups (id)
);

CREATE TABLE IF NOT EXISTS auth_log_entries (
    id VARCHAR(36) NOT NULL,
    auth_request_id VARCHAR(36) NOT NULL,
    user_id VARCHAR(36) NOT NULL,
    approver_user_id VARCHAR(36),
    integration_id VARCHAR(36) NOT NULL,
    username VARCHAR(128) NOT NULL,
    system VARCHAR(128) NOT NULL,
    pam_service VARCHAR(64) NOT NULL,
    source_ip VARCHAR(64),
    status VARCHAR(32) NOT NULL,
    factor VARCHAR(32) NOT NULL,
    fail_mode_effective VARCHAR(16) NOT NULL,
    detail JSON NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    decided_at TIMESTAMP WITH TIME ZONE,
    approved_by_device_id VARCHAR(36),
    PRIMARY KEY (id),
    FOREIGN KEY(auth_request_id) REFERENCES auth_requests (id)
);

CREATE TABLE IF NOT EXISTS device_nonces (
    id SERIAL NOT NULL,
    device_id VARCHAR(36) NOT NULL,
    nonce VARCHAR(128) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_device_nonce UNIQUE (device_id, nonce),
    FOREIGN KEY(device_id) REFERENCES devices (id)
);


ALTER TABLE devices ADD COLUMN IF NOT EXISTS key_type VARCHAR(32) NOT NULL DEFAULT 'ed25519';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS enrollment_expires_at TIMESTAMPTZ;
UPDATE devices SET enrollment_token_hash=NULL
WHERE enrollment_token_hash IS NOT NULL AND enrollment_expires_at IS NULL;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_used_step INTEGER;
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS principal_username VARCHAR(128);
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS approver_username VARCHAR(128);
ALTER TABLE integrations ADD COLUMN IF NOT EXISTS system_name VARCHAR(128);
ALTER TABLE auth_requests ADD COLUMN IF NOT EXISTS approver_user_id VARCHAR(36);
ALTER TABLE auth_log_entries ADD COLUMN IF NOT EXISTS approver_user_id VARCHAR(36);
DO $migration$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid='auth_requests'::regclass
                   AND attname='consumed_at' AND NOT attisdropped) THEN
        ALTER TABLE auth_requests ADD COLUMN consumed_at TIMESTAMPTZ;
        UPDATE auth_requests SET consumed_at=COALESCE(decided_at,created_at)
        WHERE status='approved' AND consumed_at IS NULL;
    END IF;
END $migration$;


CREATE UNIQUE INDEX IF NOT EXISTS ix_integrations_client_id ON integrations (client_id);

CREATE INDEX IF NOT EXISTS ix_policies_subject_key ON policies (subject_key);

CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username ON users (username);

CREATE INDEX IF NOT EXISTS ix_auth_requests_approver_user_id ON auth_requests (approver_user_id);

CREATE INDEX IF NOT EXISTS ix_auth_requests_integration_id ON auth_requests (integration_id);

CREATE INDEX IF NOT EXISTS ix_auth_requests_status ON auth_requests (status);

CREATE INDEX IF NOT EXISTS ix_auth_requests_user_id ON auth_requests (user_id);

CREATE INDEX IF NOT EXISTS ix_auth_requests_username ON auth_requests (username);

CREATE UNIQUE INDEX IF NOT EXISTS ix_auth_requests_ssh_key_fp ON auth_requests ((detail->'ssh'->>'key_fp')) WHERE (detail->'ssh'->>'key_fp') IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_backup_codes_user_id ON backup_codes (user_id);

CREATE INDEX IF NOT EXISTS ix_devices_user_id ON devices (user_id);

CREATE INDEX IF NOT EXISTS ix_nonces_created_at ON nonces (created_at);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_approver_user_id ON auth_log_entries (approver_user_id);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_auth_request_id ON auth_log_entries (auth_request_id);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_created_at ON auth_log_entries (created_at);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_integration_id ON auth_log_entries (integration_id);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_status ON auth_log_entries (status);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_user_id ON auth_log_entries (user_id);

CREATE INDEX IF NOT EXISTS ix_auth_log_entries_username ON auth_log_entries (username);

CREATE INDEX IF NOT EXISTS ix_device_nonces_created_at ON device_nonces (created_at);

CREATE INDEX IF NOT EXISTS ix_device_nonces_device_id ON device_nonces (device_id);


CREATE TABLE IF NOT EXISTS auth_outcomes (
    request_id VARCHAR(36) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    detail JSON NOT NULL,
    PRIMARY KEY (request_id),
    CONSTRAINT auth_outcome_value CHECK (outcome IN ('approved', 'denied', 'unanswered'))
);

CREATE INDEX IF NOT EXISTS ix_auth_outcomes_occurred_at ON auth_outcomes (occurred_at);

CREATE INDEX IF NOT EXISTS ix_auth_outcomes_outcome ON auth_outcomes (outcome);

CREATE TABLE IF NOT EXISTS auth_events (
    id VARCHAR(36) NOT NULL,
    request_id VARCHAR(36) NOT NULL,
    event VARCHAR(48) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    retain_until TIMESTAMP WITH TIME ZONE NOT NULL,
    detail JSON NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS ix_auth_events_created_at ON auth_events (created_at);

CREATE INDEX IF NOT EXISTS ix_auth_events_event ON auth_events (event);

CREATE INDEX IF NOT EXISTS ix_auth_events_request_id ON auth_events (request_id);

CREATE INDEX IF NOT EXISTS ix_auth_events_retain_until ON auth_events (retain_until);

CREATE TABLE IF NOT EXISTS auth_export_receipts (
    id VARCHAR(36) NOT NULL,
    event_id VARCHAR(36) NOT NULL,
    status VARCHAR(24) NOT NULL,
    error VARCHAR(64),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    FOREIGN KEY(event_id) REFERENCES auth_events (id)
);

CREATE INDEX IF NOT EXISTS ix_auth_export_receipts_created_at ON auth_export_receipts (created_at);

CREATE INDEX IF NOT EXISTS ix_auth_export_receipts_event_id ON auth_export_receipts (event_id);

CREATE INDEX IF NOT EXISTS ix_auth_export_receipts_status ON auth_export_receipts (status);

CREATE OR REPLACE FUNCTION duohome_append_only_guard() RETURNS trigger
LANGUAGE plpgsql AS $guard$
BEGIN
    RAISE EXCEPTION '% rows are append-only', TG_TABLE_NAME;
END $guard$;


DO $trigger$
DECLARE
    table_name text;
    operation text;
    trigger_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['audit_logs','auth_log_entries','auth_outcomes','auth_events','auth_export_receipts']
    LOOP
        FOREACH operation IN ARRAY ARRAY['UPDATE','DELETE']
        LOOP
            trigger_name := 'trg_' || table_name || '_append_only_' || lower(operation);
            IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid=table_name::regclass AND tgname=trigger_name) THEN
                EXECUTE format('CREATE TRIGGER %I BEFORE %s ON %I FOR EACH ROW EXECUTE FUNCTION duohome_append_only_guard()',
                               trigger_name, operation, table_name);
            END IF;
        END LOOP;
    END LOOP;
END $trigger$;

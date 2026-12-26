//! Portable SQLite + PostgreSQL DDL for IAM identity and authorization audit tables.

/// Explicit idempotent DDL creating `iam_accounts`, `iam_external_identities`, and `iam_sessions`
/// across both SQLite and PostgreSQL.
#[cfg(feature = "identity")]
pub const IAM_IDENTITY_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS iam_accounts (
    principal_id TEXT PRIMARY KEY,
    principal_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    version BIGINT NOT NULL CHECK (version >= 1),
    auth_version BIGINT NOT NULL CHECK (auth_version >= 1),
    revocation_watermark_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS iam_external_identities (
    provider TEXT NOT NULL,
    tenant_or_app TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    principal_id TEXT NOT NULL REFERENCES iam_accounts(principal_id),
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (provider, tenant_or_app, external_subject)
);
CREATE INDEX IF NOT EXISTS idx_iam_external_identities_principal
    ON iam_external_identities (principal_id);
CREATE TABLE IF NOT EXISTS iam_sessions (
    session_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES iam_accounts(principal_id),
    issuer TEXT NOT NULL,
    application TEXT NOT NULL,
    environment TEXT NOT NULL,
    auth_version BIGINT NOT NULL CHECK (auth_version >= 1),
    access_token_hash TEXT NOT NULL UNIQUE,
    current_refresh_hash TEXT UNIQUE,
    previous_refresh_hash TEXT,
    issued_at_ms BIGINT NOT NULL,
    access_expires_at_ms BIGINT NOT NULL,
    refresh_expires_at_ms BIGINT,
    absolute_expires_at_ms BIGINT,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at_ms BIGINT
);
CREATE INDEX IF NOT EXISTS idx_iam_sessions_principal_revoked
    ON iam_sessions (principal_id, revoked);
CREATE INDEX IF NOT EXISTS idx_iam_sessions_previous_refresh
    ON iam_sessions (previous_refresh_hash)
    WHERE previous_refresh_hash IS NOT NULL;";

/// Explicit idempotent DDL creating `iam_authz_audit_events` across both SQLite and PostgreSQL.
#[cfg(feature = "access")]
pub const IAM_AUTHZ_AUDIT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS iam_authz_audit_events (
    event_id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_source TEXT NOT NULL,
    target_scope_kind TEXT NOT NULL,
    target_scope_id TEXT,
    action TEXT NOT NULL,
    allowed BOOLEAN NOT NULL,
    deny_reason_code TEXT,
    delegation_id TEXT,
    delegator_id TEXT,
    execution_id TEXT,
    task_name TEXT,
    correlation_id TEXT,
    oauth_constrained BOOLEAN NOT NULL,
    occurred_at_ms BIGINT NOT NULL CHECK (occurred_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_occurred_at
    ON iam_authz_audit_events (occurred_at_ms);
CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_actor_occurred_at
    ON iam_authz_audit_events (actor_id, occurred_at_ms);";

/// Explicit idempotent DDL creating `iam_principal_snapshots` and `iam_grants` across both SQLite
/// and PostgreSQL.
#[cfg(feature = "access")]
pub const IAM_GRANTS_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS iam_principal_snapshots (
    principal_id TEXT PRIMARY KEY,
    active BOOLEAN NOT NULL,
    revoked BOOLEAN NOT NULL
);
CREATE TABLE IF NOT EXISTS iam_grants (
    principal_id TEXT NOT NULL REFERENCES iam_principal_snapshots(principal_id) ON DELETE CASCADE,
    grant_idx BIGINT NOT NULL CHECK (grant_idx >= 0),
    source_kind TEXT NOT NULL,
    source_name TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    scope_id TEXT,
    actions_json TEXT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    not_before_ms BIGINT,
    expires_at_ms BIGINT,
    PRIMARY KEY (principal_id, grant_idx)
);
CREATE INDEX IF NOT EXISTS idx_iam_grants_principal
    ON iam_grants (principal_id);";

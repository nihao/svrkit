//! Normalized, schema-qualified native PostgreSQL DDL and migrations for `svrkit-iam`.
//!
//! Every statement qualifies all tables with `"{schema}".<table>` so migrations and runtime queries
//! execute safely under `CatalogOnly` (`SET search_path = pg_catalog`).

use svrkit_pg::{PgError, PgMigration, PgSchema};

/// Canonical table name for IAM accounts.
pub const IAM_ACCOUNTS_TABLE: &str = "iam_accounts";
/// Canonical table name for external identity provider subject links.
pub const IAM_EXTERNAL_IDENTITIES_TABLE: &str = "iam_external_identities";
/// Canonical table name for opaque access/refresh session families.
pub const IAM_SESSIONS_TABLE: &str = "iam_sessions";
/// Canonical table name for principal authorization snapshot headers.
pub const IAM_PRINCIPAL_SNAPSHOTS_TABLE: &str = "iam_principal_snapshots";
/// Canonical table name for normalized principal grants.
pub const IAM_GRANTS_TABLE: &str = "iam_grants";
/// Canonical table name for account lifecycle audit events (`UUID` PK).
pub const IAM_ACCOUNT_AUDIT_EVENTS_TABLE: &str = "iam_account_audit_events";
/// Canonical table name for authorization decision audit events (`UUID` PK).
pub const IAM_AUTHZ_AUDIT_EVENTS_TABLE: &str = "iam_authz_audit_events";

/// Generates the schema-qualified native PostgreSQL DDL for all `svrkit-iam` tables:
/// - `"{schema}".iam_accounts`
/// - `"{schema}".iam_external_identities`
/// - `"{schema}".iam_sessions` (RFC 7519 `(issuer, audience)` + RFC 9700 `(family_id UUID, generation BIGINT)`)
/// - `"{schema}".iam_principal_snapshots` & `"{schema}".iam_grants` (`JSONB` actions + `TIMESTAMPTZ`)
/// - `"{schema}".iam_account_audit_events` & `"{schema}".iam_authz_audit_events` (`UUID` PK)
pub fn iam_schema_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let accounts = schema.qualify_table(IAM_ACCOUNTS_TABLE)?;
    let external = schema.qualify_table(IAM_EXTERNAL_IDENTITIES_TABLE)?;
    let sessions = schema.qualify_table(IAM_SESSIONS_TABLE)?;
    let snapshots = schema.qualify_table(IAM_PRINCIPAL_SNAPSHOTS_TABLE)?;
    let grants = schema.qualify_table(IAM_GRANTS_TABLE)?;
    let account_audit = schema.qualify_table(IAM_ACCOUNT_AUDIT_EVENTS_TABLE)?;
    let authz_audit = schema.qualify_table(IAM_AUTHZ_AUDIT_EVENTS_TABLE)?;

    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {accounts} (\
            principal_id TEXT PRIMARY KEY, \
            principal_kind TEXT NOT NULL CHECK (principal_kind IN ('user', 'service', 'client')), \
            status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'suspended')), \
            version BIGINT NOT NULL CHECK (version >= 1), \
            auth_version BIGINT NOT NULL CHECK (auth_version >= 1), \
            revocation_watermark TIMESTAMPTZ, \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL\
        );\n\
        CREATE TABLE IF NOT EXISTS {external} (\
            provider TEXT NOT NULL, \
            tenant_or_app TEXT NOT NULL, \
            external_subject TEXT NOT NULL, \
            principal_id TEXT NOT NULL REFERENCES {accounts}(principal_id) ON DELETE CASCADE, \
            created_at TIMESTAMPTZ NOT NULL, \
            PRIMARY KEY (provider, tenant_or_app, external_subject)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_iam_external_identities_principal \
            ON {external} (principal_id);\n\
        CREATE TABLE IF NOT EXISTS {sessions} (\
            session_id UUID PRIMARY KEY, \
            family_id UUID NOT NULL UNIQUE, \
            generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0), \
            principal_id TEXT NOT NULL REFERENCES {accounts}(principal_id) ON DELETE CASCADE, \
            issuer TEXT NOT NULL, \
            audience TEXT NOT NULL, \
            auth_version BIGINT NOT NULL CHECK (auth_version >= 1), \
            access_token_hash TEXT NOT NULL UNIQUE, \
            current_refresh_hash TEXT UNIQUE, \
            issued_at TIMESTAMPTZ NOT NULL, \
            access_expires_at TIMESTAMPTZ NOT NULL, \
            refresh_expires_at TIMESTAMPTZ, \
            absolute_expires_at TIMESTAMPTZ, \
            revoked BOOLEAN NOT NULL DEFAULT FALSE, \
            revoked_at TIMESTAMPTZ, \
            CHECK (access_expires_at >= issued_at), \
            CHECK (refresh_expires_at IS NULL OR refresh_expires_at >= issued_at), \
            CHECK (absolute_expires_at IS NULL OR absolute_expires_at >= issued_at)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_iam_sessions_principal_revoked \
            ON {sessions} (principal_id, revoked);\n\
        CREATE TABLE IF NOT EXISTS {snapshots} (\
            principal_id TEXT PRIMARY KEY REFERENCES {accounts}(principal_id) ON DELETE CASCADE, \
            active BOOLEAN NOT NULL, \
            revoked BOOLEAN NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL\
        );\n\
        CREATE TABLE IF NOT EXISTS {grants} (\
            principal_id TEXT NOT NULL REFERENCES {snapshots}(principal_id) ON DELETE CASCADE, \
            grant_idx INTEGER NOT NULL CHECK (grant_idx >= 0), \
            source_kind TEXT NOT NULL CHECK (source_kind IN ('role', 'relation')), \
            source_name TEXT NOT NULL, \
            scope_kind TEXT NOT NULL, \
            scope_id TEXT, \
            actions JSONB NOT NULL, \
            revoked BOOLEAN NOT NULL DEFAULT FALSE, \
            not_before TIMESTAMPTZ, \
            expires_at TIMESTAMPTZ, \
            PRIMARY KEY (principal_id, grant_idx), \
            CHECK (source_kind <> 'relation' OR scope_id IS NOT NULL), \
            CHECK (not_before IS NULL OR expires_at IS NULL OR expires_at > not_before)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_iam_grants_principal \
            ON {grants} (principal_id);\n\
        CREATE TABLE IF NOT EXISTS {account_audit} (\
            event_id UUID PRIMARY KEY, \
            principal_id TEXT NOT NULL REFERENCES {accounts}(principal_id) ON DELETE CASCADE, \
            event_kind TEXT NOT NULL CHECK (event_kind IN ('created', 'status_changed', 'credentials_invalidated', 'watermark_advanced')), \
            previous_version BIGINT NOT NULL CHECK (previous_version >= 0), \
            new_version BIGINT NOT NULL CHECK (new_version >= 1), \
            auth_version BIGINT NOT NULL CHECK (auth_version >= 1), \
            status TEXT NOT NULL CHECK (status IN ('active', 'disabled', 'suspended')), \
            revocation_watermark TIMESTAMPTZ, \
            invalidate_sessions BOOLEAN NOT NULL, \
            correlation_id TEXT, \
            occurred_at TIMESTAMPTZ NOT NULL\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_iam_account_audit_events_principal_occurred \
            ON {account_audit} (principal_id, occurred_at DESC);\n\
        CREATE TABLE IF NOT EXISTS {authz_audit} (\
            event_id UUID PRIMARY KEY, \
            actor_id TEXT NOT NULL, \
            actor_source TEXT NOT NULL, \
            target_scope_kind TEXT NOT NULL, \
            target_scope_id TEXT, \
            action TEXT NOT NULL, \
            allowed BOOLEAN NOT NULL, \
            deny_reason_code TEXT, \
            delegation_id TEXT, \
            delegator_id TEXT, \
            execution_id TEXT, \
            task_name TEXT, \
            correlation_id TEXT, \
            oauth_constrained BOOLEAN NOT NULL, \
            occurred_at TIMESTAMPTZ NOT NULL, \
            CHECK ((allowed AND deny_reason_code IS NULL) OR (NOT allowed AND deny_reason_code IS NOT NULL))\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_occurred_at \
            ON {authz_audit} (occurred_at DESC);\n\
        CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_actor_occurred_at \
            ON {authz_audit} (actor_id, occurred_at DESC);"
    ))
}

/// Returns the schema-qualified [`PgMigration`] creating all normalized `svrkit-iam` tables.
pub fn iam_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = iam_schema_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_iam",
        version,
        "svrkit_iam_v1",
        ddl,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iam_ddl_uses_native_pg_types_iss_aud_and_generation_counter()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("iam_app")?;
        let ddl = iam_schema_ddl(&schema)?;
        assert!(ddl.contains("\"iam_app\".\"iam_accounts\""));
        assert!(ddl.contains("\"iam_app\".\"iam_external_identities\""));
        assert!(ddl.contains("\"iam_app\".\"iam_sessions\""));
        assert!(ddl.contains("\"iam_app\".\"iam_principal_snapshots\""));
        assert!(ddl.contains("\"iam_app\".\"iam_grants\""));
        assert!(ddl.contains("\"iam_app\".\"iam_account_audit_events\""));
        assert!(ddl.contains("\"iam_app\".\"iam_authz_audit_events\""));

        assert!(ddl.contains("family_id UUID NOT NULL UNIQUE"));
        assert!(ddl.contains("generation BIGINT NOT NULL DEFAULT 0 CHECK (generation >= 0)"));
        assert!(ddl.contains("issuer TEXT NOT NULL"));
        assert!(ddl.contains("audience TEXT NOT NULL"));
        assert!(ddl.contains("actions JSONB NOT NULL"));
        assert!(ddl.contains("event_id UUID PRIMARY KEY"));
        assert!(ddl.contains("TIMESTAMPTZ"));

        // Retired legacy columns must not exist.
        assert!(!ddl.contains("previous_refresh_hash"));
        assert!(!ddl.contains("application TEXT"));
        assert!(!ddl.contains("environment TEXT"));
        assert!(!ddl.contains("actions_json"));
        Ok(())
    }
}

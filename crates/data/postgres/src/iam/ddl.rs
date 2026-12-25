//! Explicit, idempotent schema-qualified DDL generators for PostgreSQL IAM tables.

use super::{PgIamStore, quoted_table};

impl PgIamStore {
    /// Returns explicit, idempotent schema-qualified DDL for `iam_accounts`,
    /// `iam_external_identities`, and `iam_sessions` (safe under `search_path = pg_catalog`).
    #[cfg(feature = "iam-identity")]
    #[must_use]
    pub fn identity_schema_ddl(&self) -> String {
        let accounts = quoted_table(&self.accounts_table);
        let ext = quoted_table(&self.external_identities_table);
        let sessions = quoted_table(&self.sessions_table);
        format!(
            "CREATE TABLE IF NOT EXISTS {accounts} (\
                principal_id text PRIMARY KEY, \
                principal_kind text NOT NULL, \
                status text NOT NULL, \
                version bigint NOT NULL CHECK (version >= 1), \
                auth_version bigint NOT NULL CHECK (auth_version >= 1), \
                revocation_watermark_ms bigint, \
                created_at_ms bigint NOT NULL, \
                updated_at_ms bigint NOT NULL\
            ); \
            CREATE TABLE IF NOT EXISTS {ext} (\
                provider text NOT NULL, \
                tenant_or_app text NOT NULL, \
                external_subject text NOT NULL, \
                principal_id text NOT NULL REFERENCES {accounts}(principal_id), \
                created_at_ms bigint NOT NULL, \
                PRIMARY KEY (provider, tenant_or_app, external_subject)\
            ); \
            CREATE INDEX IF NOT EXISTS \"iam_external_identities_principal_id_idx\" \
                ON {ext} (principal_id); \
            CREATE TABLE IF NOT EXISTS {sessions} (\
                session_id text PRIMARY KEY, \
                principal_id text NOT NULL REFERENCES {accounts}(principal_id), \
                issuer text NOT NULL, \
                application text NOT NULL, \
                environment text NOT NULL, \
                auth_version bigint NOT NULL CHECK (auth_version >= 1), \
                access_token_hash text NOT NULL UNIQUE, \
                current_refresh_hash text UNIQUE, \
                previous_refresh_hash text, \
                issued_at_ms bigint NOT NULL, \
                access_expires_at_ms bigint NOT NULL, \
                refresh_expires_at_ms bigint, \
                absolute_expires_at_ms bigint, \
                revoked boolean NOT NULL DEFAULT false, \
                revoked_at_ms bigint\
            ); \
            CREATE INDEX IF NOT EXISTS \"iam_sessions_principal_revoked_idx\" \
                ON {sessions} (principal_id, revoked); \
            CREATE INDEX IF NOT EXISTS \"iam_sessions_previous_refresh_hash_idx\" \
                ON {sessions} (previous_refresh_hash) \
                WHERE previous_refresh_hash IS NOT NULL;"
        )
    }

    /// Returns explicit, idempotent schema-qualified DDL for `iam_authz_audit_events`
    /// (safe under `search_path = pg_catalog`).
    #[cfg(feature = "iam-access")]
    #[must_use]
    pub fn authz_audit_schema_ddl(&self) -> String {
        let audit = quoted_table(&self.authz_audit_table);
        format!(
            "CREATE TABLE IF NOT EXISTS {audit} (\
                event_id uuid PRIMARY KEY, \
                actor_id text NOT NULL, \
                actor_source text NOT NULL, \
                target_scope_kind text NOT NULL, \
                target_scope_id text, \
                action text NOT NULL, \
                allowed boolean NOT NULL, \
                deny_reason_code text, \
                delegation_id text, \
                delegator_id text, \
                execution_id text, \
                task_name text, \
                correlation_id text, \
                oauth_constrained boolean NOT NULL, \
                occurred_at_ms bigint NOT NULL\
            ); \
            CREATE INDEX IF NOT EXISTS \"iam_authz_audit_events_occurred_at_idx\" \
                ON {audit} (occurred_at_ms); \
            CREATE INDEX IF NOT EXISTS \"iam_authz_audit_events_actor_occurred_at_idx\" \
                ON {audit} (actor_id, occurred_at_ms);"
        )
    }
}

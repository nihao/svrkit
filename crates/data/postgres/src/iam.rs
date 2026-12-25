//! Schema-qualified PostgreSQL IAM persistence adapter for accounts, external identity links,
//! opaque access/refresh sessions (with RFC 9700 rotation & replay revocation), and authorization
//! audit events.
//!
//! All SQL statements reference schema-qualified tables (`"{schema}"."{table}"` validated via
//! [`QualifiedTable`]) so every operation runs cleanly under
//! [`crate::PgPoolConfig::hardened`] (`search_path = pg_catalog`).
//!
//! # Security & Transaction Contracts
//! - Raw access and refresh tokens are **never** stored; callers must pass pre-hashed digests
//!   (for example, via `svrkit_auth::hash_opaque_token`).
//! - DDL is explicit and caller-owned via `identity_schema_ddl` and `authz_audit_schema_ddl`
//!   (no hidden migrations on connect).
//! - All pure domain decisions delegate to `svrkit_iam` and `svrkit_auth`.
//! - When `rotate_refresh_token_hash` returns `Ok(PgRefreshOutcome::FamilyRevoked { .. })`, the
//!   session family has been revoked inside the caller's transaction; callers **MUST commit** that
//!   transaction before rejecting the client so RFC 9700 replay revocation persists.

#[cfg(feature = "iam-identity")]
use std::fmt;

use sqlx::postgres::PgRow;
use sqlx::{FromRow, PgExecutor, Row};
#[cfg(feature = "iam-identity")]
use sqlx::{Postgres, Transaction};
#[cfg(feature = "iam-identity")]
use svrkit_auth::{
    AccessSessionRecord, RefreshDecision, RefreshRotationPolicy, RefreshSessionRecord,
    SessionRejectReason, decide_refresh_rotation,
};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_iam::PrincipalSource;
#[cfg(feature = "iam-identity")]
use svrkit_iam::account::{
    AccountError, AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink,
};
#[cfg(feature = "iam-access")]
use svrkit_iam::audit::{AuthzAuditRecord, AuthzOutcome};
#[cfg(feature = "iam-identity")]
use svrkit_iam::identity::{
    IdentityBinding, IdentityFact, IdentityRejectReason, VerifiedIdentity, evaluate_identity,
};
#[cfg(feature = "iam-identity")]
use svrkit_iam::{PrincipalId, PrincipalKind};
use thiserror::Error;
#[cfg(feature = "iam-access")]
use uuid::Uuid;

use crate::pure::QualifiedTable;
use crate::retry::classify_sqlx_error;

const ACCOUNTS_TABLE_NAME: &str = "iam_accounts";
const EXTERNAL_IDENTITIES_TABLE_NAME: &str = "iam_external_identities";
const SESSIONS_TABLE_NAME: &str = "iam_sessions";
const AUTHZ_AUDIT_TABLE_NAME: &str = "iam_authz_audit_events";

const SQLSTATE_UNIQUE_VIOLATION: &str = "23505";
#[cfg(feature = "iam-identity")]
const SQLSTATE_FOREIGN_KEY_VIOLATION: &str = "23503";

/// Maximum bounded page size permitted by `list_authz_audit_events_for_actor`.
#[cfg(feature = "iam-access")]
pub const MAX_AUTHZ_AUDIT_LIST_LIMIT: i64 = 1_000;

/// Protocol-agnostic errors produced by PostgreSQL IAM persistence operations.
#[derive(Debug, Error)]
pub enum PgIamError {
    #[error("invalid IAM PostgreSQL schema: {reason}")]
    InvalidSchema { reason: &'static str },
    #[error("invalid IAM input field `{field}`")]
    InvalidInput { field: &'static str },
    #[error("IAM {entity} not found")]
    NotFound { entity: &'static str },
    #[error("IAM {entity} already exists")]
    AlreadyExists { entity: &'static str },
    #[cfg(feature = "iam-identity")]
    #[error("account lifecycle error: {0}")]
    Account(#[from] AccountError),
    #[cfg(feature = "iam-identity")]
    #[error("identity verification rejected: {0}")]
    Identity(#[from] IdentityRejectReason),
    #[cfg(feature = "iam-identity")]
    #[error("session rejected: {0}")]
    Session(#[from] SessionRejectReason),
    #[error("corrupt IAM persisted fact: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL IAM database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl ClassifyRetry for PgIamError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Database(err) => classify_sqlx_error(err),
            _ => RetryClass::Permanent,
        }
    }
}

/// Configured PostgreSQL IAM store targeting validated schema-qualified tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgIamStore {
    accounts_table: QualifiedTable,
    external_identities_table: QualifiedTable,
    sessions_table: QualifiedTable,
    authz_audit_table: QualifiedTable,
}

impl PgIamStore {
    /// Creates a store targeting the four IAM tables inside `schema`.
    ///
    /// Rejects invalid PostgreSQL schema identifiers via [`QualifiedTable::new`].
    pub fn new(schema: impl Into<String>) -> Result<Self, PgIamError> {
        let schema = schema.into();
        let make = |table: &str| {
            QualifiedTable::new(&schema, table).map_err(|_| PgIamError::InvalidSchema {
                reason: "schema must match ^[a-z_][a-z0-9_]{0,62}$",
            })
        };
        Ok(Self {
            accounts_table: make(ACCOUNTS_TABLE_NAME)?,
            external_identities_table: make(EXTERNAL_IDENTITIES_TABLE_NAME)?,
            sessions_table: make(SESSIONS_TABLE_NAME)?,
            authz_audit_table: make(AUTHZ_AUDIT_TABLE_NAME)?,
        })
    }

    /// Returns the validated PostgreSQL schema name.
    #[must_use]
    pub fn schema(&self) -> &str {
        self.accounts_table.schema()
    }

    /// Returns the qualified `iam_accounts` table identifier.
    #[must_use]
    pub const fn accounts_table(&self) -> &QualifiedTable {
        &self.accounts_table
    }

    /// Returns the qualified `iam_external_identities` table identifier.
    #[must_use]
    pub const fn external_identities_table(&self) -> &QualifiedTable {
        &self.external_identities_table
    }

    /// Returns the qualified `iam_sessions` table identifier.
    #[must_use]
    pub const fn sessions_table(&self) -> &QualifiedTable {
        &self.sessions_table
    }

    /// Returns the qualified `iam_authz_audit_events` table identifier.
    #[must_use]
    pub const fn authz_audit_table(&self) -> &QualifiedTable {
        &self.authz_audit_table
    }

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
                auth_version bigint NOT NULL, \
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

/// Parameters for inserting a new persisted opaque session (using pre-hashed token digests).
///
/// Token digests are redacted in [`fmt::Debug`] output.
#[cfg(feature = "iam-identity")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewPgSession<'a> {
    pub session_id: &'a str,
    pub principal_id: &'a PrincipalId,
    pub binding: IdentityBinding<'a>,
    pub auth_version: u64,
    pub access_token_hash: &'a str,
    pub refresh_token_hash: Option<&'a str>,
    pub issued_at: EpochMs,
    pub access_expires_at: EpochMs,
    pub refresh_expires_at: Option<EpochMs>,
    pub absolute_expires_at: Option<EpochMs>,
}

#[cfg(feature = "iam-identity")]
impl fmt::Debug for NewPgSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPgSession")
            .field("session_id", &self.session_id)
            .field("principal_id", &self.principal_id)
            .field("binding", &self.binding)
            .field("auth_version", &self.auth_version)
            .field("access_token_hash", &"<redacted>")
            .field(
                "refresh_token_hash",
                &self.refresh_token_hash.map(|_| "<redacted>"),
            )
            .field("issued_at", &self.issued_at)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish()
    }
}

/// Outcome of an atomic RFC 9700 refresh-token rotation in PostgreSQL.
///
/// When [`PgRefreshOutcome::FamilyRevoked`] is returned, the session family has been marked
/// revoked inside `tx`; the caller **MUST commit** `tx` before rejecting the client so the
/// replay revocation is durably persisted.
#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgRefreshOutcome {
    /// Active refresh token rotated; stored hashes and expirations were updated in `tx`.
    Rotated {
        session_id: String,
        principal_id: PrincipalId,
        principal_kind: PrincipalKind,
        access_expires_at: EpochMs,
        refresh_expires_at: EpochMs,
    },
    /// Replay of a previously rotated refresh token was detected (RFC 9700); the entire session
    /// family was revoked inside `tx`. Commit `tx` before returning an unauthorized error.
    FamilyRevoked {
        session_id: String,
        principal_id: PrincipalId,
        revoked_at: EpochMs,
        reason: SessionRejectReason,
    },
}

#[cfg(feature = "iam-identity")]
impl PgIamStore {
    /// Creates a new active account via [`AccountRecord::create`] inside `tx`.
    ///
    /// Maps unique constraint violation (`23505`) to [`PgIamError::AlreadyExists`].
    pub async fn create_account(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let transition = AccountRecord::create(principal_id, kind, now);
        let acct = &transition.account;
        let version = u64_to_pg_bigint(acct.version)?;
        let auth_version = u64_to_pg_bigint(acct.auth_version)?;

        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "INSERT INTO {accounts} \
             (principal_id, principal_kind, status, version, auth_version, \
              revocation_watermark_ms, created_at_ms, updated_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        );
        let rows = sqlx::query(&sql)
            .bind(acct.principal_id.as_str())
            .bind(acct.kind.as_str())
            .bind(acct.status.as_str())
            .bind(version)
            .bind(auth_version)
            .bind(acct.revocation_watermark.map(EpochMs::as_ms))
            .bind(acct.created_at.as_ms())
            .bind(acct.updated_at.as_ms())
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                ACCOUNTS_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(transition)
    }

    /// Loads an account by [`PrincipalId`], failing closed with [`PgIamError::Corrupt`] if any
    /// stored column violates domain invariants.
    pub async fn load_account<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, PgIamError> {
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM {accounts} \
             WHERE principal_id = $1"
        );
        let row: Option<AccountDbRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(executor)
            .await?;
        row.map(decode_account_row).transpose()
    }

    /// Updates an account's lifecycle status with `FOR UPDATE` row locking and optimistic CAS.
    ///
    /// Delegates transition rules to [`AccountRecord::set_status`] and, when
    /// `transition.invalidate_sessions` is `true`, revokes all active sessions for the account
    /// within the same transaction.
    pub async fn update_account_status(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let current = self.lock_account_for_update(tx, principal_id).await?;
        let transition = current.set_status(expected_version, next, now)?;
        self.apply_account_transition(tx, &current, &transition, expected_version, now)
            .await?;
        Ok(transition)
    }

    /// Invalidates all credentials and sessions for an account with `FOR UPDATE` row locking and
    /// optimistic CAS.
    ///
    /// Delegates transition rules to [`AccountRecord::invalidate_credentials`] and revokes all
    /// active sessions for the account within the same transaction.
    pub async fn invalidate_account_credentials(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, PgIamError> {
        let current = self.lock_account_for_update(tx, principal_id).await?;
        let transition = current.invalidate_credentials(expected_version, now)?;
        self.apply_account_transition(tx, &current, &transition, expected_version, now)
            .await?;
        Ok(transition)
    }

    /// Binds an [`ExternalIdentityLink`] to an existing account inside `tx`.
    ///
    /// Maps unique violation (`23505`) to [`PgIamError::AlreadyExists`] and foreign-key violation
    /// (`23503`) to [`PgIamError::NotFound`].
    pub async fn bind_external_identity(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        link: &ExternalIdentityLink,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<(), PgIamError> {
        let ext = quoted_table(&self.external_identities_table);
        let sql = format!(
            "INSERT INTO {ext} \
             (provider, tenant_or_app, external_subject, principal_id, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5)"
        );
        let rows = sqlx::query(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .bind(principal_id.as_str())
            .bind(now.as_ms())
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists {
                        entity: "external_identity",
                    }
                } else if is_sqlstate(&err, SQLSTATE_FOREIGN_KEY_VIOLATION) {
                    PgIamError::NotFound { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                EXTERNAL_IDENTITIES_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Resolves an [`ExternalIdentityLink`] to its bound [`PrincipalId`].
    pub async fn resolve_external_identity<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        link: &ExternalIdentityLink,
    ) -> Result<Option<PrincipalId>, PgIamError> {
        let ext = quoted_table(&self.external_identities_table);
        let sql = format!(
            "SELECT principal_id \
             FROM {ext} \
             WHERE provider = $1 AND tenant_or_app = $2 AND external_subject = $3"
        );
        let raw: Option<String> = sqlx::query_scalar(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .fetch_optional(executor)
            .await?;

        raw.map(|value| decode_principal_id(EXTERNAL_IDENTITIES_TABLE_NAME, &value))
            .transpose()
    }

    /// Persists a new opaque session using caller-hashed access and optional refresh digests.
    pub async fn insert_session(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session: &NewPgSession<'_>,
    ) -> Result<(), PgIamError> {
        validate_new_session(session)?;
        let auth_version =
            u64_to_pg_bigint(session.auth_version).map_err(|_| PgIamError::InvalidInput {
                field: "auth_version",
            })?;

        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "INSERT INTO {sessions} \
             (session_id, principal_id, issuer, application, environment, auth_version, \
              access_token_hash, current_refresh_hash, previous_refresh_hash, \
              issued_at_ms, access_expires_at_ms, refresh_expires_at_ms, \
              absolute_expires_at_ms, revoked, revoked_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, $9, $10, $11, $12, false, NULL)"
        );
        let rows = sqlx::query(&sql)
            .bind(session.session_id)
            .bind(session.principal_id.as_str())
            .bind(session.binding.issuer)
            .bind(session.binding.application)
            .bind(session.binding.environment)
            .bind(auth_version)
            .bind(session.access_token_hash)
            .bind(session.refresh_token_hash)
            .bind(session.issued_at.as_ms())
            .bind(session.access_expires_at.as_ms())
            .bind(session.refresh_expires_at.map(EpochMs::as_ms))
            .bind(session.absolute_expires_at.map(EpochMs::as_ms))
            .execute(&mut **tx)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists { entity: "session" }
                } else if is_sqlstate(&err, SQLSTATE_FOREIGN_KEY_VIOLATION) {
                    PgIamError::NotFound { entity: "account" }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                SESSIONS_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Verifies a presented access token digest against persisted session + account state,
    /// delegating binding and lifecycle checks to [`evaluate_identity`].
    pub async fn verify_access_token_hash<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, PgIamError> {
        if !expected_binding.is_valid() {
            return Err(PgIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_token(access_token_hash) {
            return Err(PgIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )));
        }

        let sessions = quoted_table(&self.sessions_table);
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT \
                s.session_id, \
                s.principal_id, \
                s.issuer, \
                s.application, \
                s.environment, \
                s.auth_version AS session_auth_version, \
                s.issued_at_ms, \
                s.access_expires_at_ms, \
                s.absolute_expires_at_ms, \
                s.revoked, \
                s.revoked_at_ms, \
                a.principal_kind, \
                a.status, \
                a.version AS account_version, \
                a.auth_version AS account_auth_version, \
                a.revocation_watermark_ms, \
                a.created_at_ms, \
                a.updated_at_ms \
             FROM {sessions} s \
             JOIN {accounts} a ON a.principal_id = s.principal_id \
             WHERE s.access_token_hash = $1"
        );
        let row: Option<AccessSessionDbRow> = sqlx::query_as(&sql)
            .bind(access_token_hash)
            .fetch_optional(executor)
            .await?;

        let Some(row) = row else {
            let fact = IdentityFact {
                session: None,
                binding: expected_binding,
                principal_kind: PrincipalKind::User,
                source,
                revocation_watermark: None,
            };
            return evaluate_identity(&fact, expected_binding, now).map_err(PgIamError::Identity);
        };

        evaluate_decoded_access_row(row, expected_binding, source, now)
    }

    /// Atomically locks the matching session row (`FOR UPDATE`), evaluates RFC 9700 rotation and
    /// replay rules via [`decide_refresh_rotation`], and persists either rotated token hashes or
    /// idempotent family-wide revocation within `tx`.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors the explicit RFC 9700 rotation inputs without hidden state or clocks"
    )]
    pub async fn rotate_refresh_token_hash(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        presented_refresh_hash: &str,
        next_access_hash: &str,
        next_refresh_hash: &str,
        expected_binding: IdentityBinding<'_>,
        policy: RefreshRotationPolicy,
        now: EpochMs,
    ) -> Result<PgRefreshOutcome, PgIamError> {
        if !expected_binding.is_valid() {
            return Err(PgIamError::Identity(IdentityRejectReason::InvalidBinding));
        }
        if !is_valid_token(next_access_hash) {
            return Err(PgIamError::InvalidInput {
                field: "next_access_hash",
            });
        }
        if !is_valid_token(next_refresh_hash) || next_refresh_hash == presented_refresh_hash {
            return Err(PgIamError::InvalidInput {
                field: "next_refresh_hash",
            });
        }
        if !is_valid_token(presented_refresh_hash) {
            return match decide_refresh_rotation(None, "", now.as_ms(), &policy) {
                RefreshDecision::RejectUnauthorized { reason } => Err(PgIamError::Session(reason)),
                RefreshDecision::Rotated { .. } | RefreshDecision::RevokeFamilyAndReject { .. } => {
                    Err(PgIamError::Session(SessionRejectReason::Unrecognized))
                }
            };
        }

        let sessions = quoted_table(&self.sessions_table);
        let accounts = quoted_table(&self.accounts_table);
        let select_sql = format!(
            "SELECT \
                s.session_id, \
                s.principal_id, \
                s.issuer, \
                s.application, \
                s.environment, \
                s.auth_version AS session_auth_version, \
                s.current_refresh_hash, \
                s.previous_refresh_hash, \
                s.issued_at_ms, \
                s.refresh_expires_at_ms, \
                s.absolute_expires_at_ms, \
                s.revoked, \
                s.revoked_at_ms, \
                a.principal_kind, \
                a.status, \
                a.version AS account_version, \
                a.auth_version AS account_auth_version, \
                a.revocation_watermark_ms, \
                a.created_at_ms, \
                a.updated_at_ms \
             FROM {sessions} s \
             JOIN {accounts} a ON a.principal_id = s.principal_id \
             WHERE s.current_refresh_hash = $1 OR s.previous_refresh_hash = $1 \
             FOR UPDATE OF s"
        );
        let mut rows: Vec<RefreshSessionDbRow> = sqlx::query_as(&select_sql)
            .bind(presented_refresh_hash)
            .fetch_all(&mut **tx)
            .await?;

        if rows.is_empty() {
            return match decide_refresh_rotation(None, presented_refresh_hash, now.as_ms(), &policy)
            {
                RefreshDecision::RejectUnauthorized { reason } => Err(PgIamError::Session(reason)),
                RefreshDecision::Rotated { .. } | RefreshDecision::RevokeFamilyAndReject { .. } => {
                    Err(PgIamError::Session(SessionRejectReason::Unrecognized))
                }
            };
        }
        if rows.len() > 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                SESSIONS_TABLE_NAME,
                1,
                rows.len() as u64,
            )));
        }

        let row = rows.remove(0);
        let (account, refresh_record, presented_binding) = decode_refresh_session_row(row)?;
        presented_binding
            .verify_against(expected_binding)
            .map_err(PgIamError::Identity)?;

        match decide_refresh_rotation(
            Some(&refresh_record),
            presented_refresh_hash,
            now.as_ms(),
            &policy,
        ) {
            RefreshDecision::Rotated {
                session_id,
                next_access_expires_at_ms,
                next_refresh_expires_at_ms,
                ..
            } => {
                let update_sql = format!(
                    "UPDATE {sessions} \
                     SET access_token_hash = $1, \
                         previous_refresh_hash = current_refresh_hash, \
                         current_refresh_hash = $2, \
                         access_expires_at_ms = $3, \
                         refresh_expires_at_ms = $4 \
                     WHERE session_id = $5"
                );
                let updated = sqlx::query(&update_sql)
                    .bind(next_access_hash)
                    .bind(next_refresh_hash)
                    .bind(next_access_expires_at_ms)
                    .bind(next_refresh_expires_at_ms)
                    .bind(&session_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(|err| {
                        if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                            PgIamError::AlreadyExists { entity: "session" }
                        } else {
                            PgIamError::Database(err)
                        }
                    })?
                    .rows_affected();

                if updated != 1 {
                    return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                        SESSIONS_TABLE_NAME,
                        1,
                        updated,
                    )));
                }

                Ok(PgRefreshOutcome::Rotated {
                    session_id,
                    principal_id: account.principal_id,
                    principal_kind: account.kind,
                    access_expires_at: EpochMs(next_access_expires_at_ms),
                    refresh_expires_at: EpochMs(next_refresh_expires_at_ms),
                })
            }
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at_ms,
                reason,
                ..
            } => {
                let revoke_sql = format!(
                    "UPDATE {sessions} \
                     SET revoked = true, \
                         revoked_at_ms = COALESCE(revoked_at_ms, $1) \
                     WHERE session_id = $2"
                );
                let updated = sqlx::query(&revoke_sql)
                    .bind(revoked_at_ms)
                    .bind(&session_id)
                    .execute(&mut **tx)
                    .await?
                    .rows_affected();

                if updated != 1 {
                    return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                        SESSIONS_TABLE_NAME,
                        1,
                        updated,
                    )));
                }

                Ok(PgRefreshOutcome::FamilyRevoked {
                    session_id,
                    principal_id: account.principal_id,
                    revoked_at: EpochMs(revoked_at_ms),
                    reason,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(PgIamError::Session(reason)),
        }
    }

    /// Idempotently revokes a single active session inside `tx`, returning `true` if the session
    /// transitioned from active to revoked.
    pub async fn revoke_session(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session_id: &str,
        now: EpochMs,
    ) -> Result<bool, PgIamError> {
        if !is_valid_token(session_id) {
            return Err(PgIamError::InvalidInput {
                field: "session_id",
            });
        }
        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "UPDATE {sessions} \
             SET revoked = true, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             WHERE session_id = $2 AND revoked = false"
        );
        let rows = sqlx::query(&sql)
            .bind(now.as_ms())
            .bind(session_id)
            .execute(&mut **tx)
            .await?
            .rows_affected();
        Ok(rows > 0)
    }

    /// Idempotently revokes all currently active sessions belonging to `principal_id` inside `tx`,
    /// returning the count of newly revoked sessions.
    pub async fn revoke_all_account_sessions(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
        now: EpochMs,
    ) -> Result<u64, PgIamError> {
        let sessions = quoted_table(&self.sessions_table);
        let sql = format!(
            "UPDATE {sessions} \
             SET revoked = true, \
                 revoked_at_ms = COALESCE(revoked_at_ms, $1) \
             WHERE principal_id = $2 AND revoked = false"
        );
        let rows = sqlx::query(&sql)
            .bind(now.as_ms())
            .bind(principal_id.as_str())
            .execute(&mut **tx)
            .await?
            .rows_affected();
        Ok(rows)
    }

    async fn lock_account_for_update(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        principal_id: &PrincipalId,
    ) -> Result<AccountRecord, PgIamError> {
        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark_ms, created_at_ms, updated_at_ms \
             FROM {accounts} \
             WHERE principal_id = $1 \
             FOR UPDATE"
        );
        let row: Option<AccountDbRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(&mut **tx)
            .await?;
        let Some(row) = row else {
            return Err(PgIamError::NotFound { entity: "account" });
        };
        decode_account_row(row)
    }

    async fn apply_account_transition(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        current: &AccountRecord,
        transition: &AccountTransition,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<(), PgIamError> {
        let acct = &transition.account;
        let next_version = u64_to_pg_bigint(acct.version)?;
        let next_auth_version = u64_to_pg_bigint(acct.auth_version)?;
        let expected_version_i64 = u64_to_pg_bigint(expected_version)?;

        let accounts = quoted_table(&self.accounts_table);
        let sql = format!(
            "UPDATE {accounts} \
             SET status = $1, \
                 version = $2, \
                 auth_version = $3, \
                 revocation_watermark_ms = $4, \
                 updated_at_ms = $5 \
             WHERE principal_id = $6 AND version = $7"
        );
        let rows = sqlx::query(&sql)
            .bind(acct.status.as_str())
            .bind(next_version)
            .bind(next_auth_version)
            .bind(acct.revocation_watermark.map(EpochMs::as_ms))
            .bind(acct.updated_at.as_ms())
            .bind(acct.principal_id.as_str())
            .bind(expected_version_i64)
            .execute(&mut **tx)
            .await?
            .rows_affected();

        if rows == 0 {
            return Err(PgIamError::Account(AccountError::VersionConflict {
                expected: expected_version,
                actual: current.version,
            }));
        }
        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                ACCOUNTS_TABLE_NAME,
                1,
                rows,
            )));
        }

        if transition.invalidate_sessions {
            let _ = self
                .revoke_all_account_sessions(tx, &acct.principal_id, now)
                .await?;
        }

        Ok(())
    }
}

#[cfg(feature = "iam-access")]
impl PgIamStore {
    /// Appends a secret-free [`AuthzAuditRecord`] row keyed by `event_id`.
    ///
    /// Maps unique violation (`23505`) to [`PgIamError::AlreadyExists`].
    pub async fn insert_authz_audit_event<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        event_id: Uuid,
        record: &AuthzAuditRecord,
    ) -> Result<(), PgIamError> {
        let (allowed, deny_reason_code) = validate_authz_audit_input(event_id, record)?;
        let audit = quoted_table(&self.authz_audit_table);
        let sql = format!(
            "INSERT INTO {audit} \
             (event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
              allowed, deny_reason_code, delegation_id, delegator_id, execution_id, task_name, \
              correlation_id, oauth_constrained, occurred_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
        );
        let rows = sqlx::query(&sql)
            .bind(event_id)
            .bind(&record.actor_id)
            .bind(&record.actor_source)
            .bind(&record.target_scope_kind)
            .bind(&record.target_scope_id)
            .bind(&record.action)
            .bind(allowed)
            .bind(deny_reason_code)
            .bind(&record.delegation_id)
            .bind(&record.delegator_id)
            .bind(&record.execution_id)
            .bind(&record.task_name)
            .bind(&record.correlation_id)
            .bind(record.oauth_constrained)
            .bind(record.occurred_at.as_ms())
            .execute(executor)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists {
                        entity: "authz_audit_event",
                    }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                AUTHZ_AUDIT_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Lists authorization audit events for `actor_id` ordered newest-first (`occurred_at_ms DESC`),
    /// enforcing a bounded `limit` in `1..=1000` and failing closed on malformed rows.
    pub async fn list_authz_audit_events_for_actor<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        actor_id: &str,
        limit: i64,
    ) -> Result<Vec<(Uuid, AuthzAuditRecord)>, PgIamError> {
        if !is_valid_token(actor_id) {
            return Err(PgIamError::InvalidInput { field: "actor_id" });
        }
        validate_authz_audit_limit(limit)?;

        let audit = quoted_table(&self.authz_audit_table);
        let sql = format!(
            "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
                    allowed, deny_reason_code, delegation_id, delegator_id, execution_id, \
                    task_name, correlation_id, oauth_constrained, occurred_at_ms \
             FROM {audit} \
             WHERE actor_id = $1 \
             ORDER BY occurred_at_ms DESC, event_id DESC \
             LIMIT $2"
        );
        let rows: Vec<AuthzAuditDbRow> = sqlx::query_as(&sql)
            .bind(actor_id)
            .bind(limit)
            .fetch_all(executor)
            .await?;

        rows.into_iter().map(decode_authz_audit_row).collect()
    }
}

fn quoted_table(table: &QualifiedTable) -> String {
    format!("\"{}\".\"{}\"", table.schema(), table.table())
}

fn is_valid_token(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

fn is_sqlstate(error: &sqlx::Error, expected: &str) -> bool {
    error
        .as_database_error()
        .and_then(|err| err.code())
        .as_deref()
        == Some(expected)
}

#[cfg(feature = "iam-identity")]
fn u64_to_pg_bigint(value: u64) -> Result<i64, PgIamError> {
    if value == 0 {
        return Err(PgIamError::Account(AccountError::VersionOverflow));
    }
    i64::try_from(value).map_err(|_| PgIamError::Account(AccountError::VersionOverflow))
}

#[cfg(feature = "iam-identity")]
fn decode_positive_u64(
    entity: &'static str,
    field: &'static str,
    raw: i64,
) -> Result<u64, PgIamError> {
    if raw < 1 {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            entity,
            field,
            format!("stored value {raw} must be >= 1"),
        )));
    }
    u64::try_from(raw).map_err(|_| {
        PgIamError::Corrupt(DataIntegrityError::new(
            entity,
            field,
            "stored bigint cannot be represented as u64",
        ))
    })
}

#[cfg(feature = "iam-identity")]
fn decode_principal_id(entity: &'static str, raw: &str) -> Result<PrincipalId, PgIamError> {
    PrincipalId::parse(raw).map_err(|err| {
        PgIamError::Corrupt(DataIntegrityError::with_source(
            entity,
            "principal_id",
            "stored principal_id is invalid",
            err,
        ))
    })
}

#[cfg(feature = "iam-identity")]
fn validate_new_session(session: &NewPgSession<'_>) -> Result<(), PgIamError> {
    if !is_valid_token(session.session_id) {
        return Err(PgIamError::InvalidInput {
            field: "session_id",
        });
    }
    if !session.binding.is_valid() {
        return Err(PgIamError::InvalidInput { field: "binding" });
    }
    if session.auth_version == 0 || i64::try_from(session.auth_version).is_err() {
        return Err(PgIamError::InvalidInput {
            field: "auth_version",
        });
    }
    if !is_valid_token(session.access_token_hash) {
        return Err(PgIamError::InvalidInput {
            field: "access_token_hash",
        });
    }
    if session.access_expires_at < session.issued_at {
        return Err(PgIamError::InvalidInput {
            field: "access_expires_at",
        });
    }
    if session
        .absolute_expires_at
        .is_some_and(|abs| abs < session.issued_at)
    {
        return Err(PgIamError::InvalidInput {
            field: "absolute_expires_at",
        });
    }
    match (session.refresh_token_hash, session.refresh_expires_at) {
        (Some(hash), Some(refresh_exp)) => {
            if !is_valid_token(hash) {
                return Err(PgIamError::InvalidInput {
                    field: "refresh_token_hash",
                });
            }
            if refresh_exp < session.issued_at {
                return Err(PgIamError::InvalidInput {
                    field: "refresh_expires_at",
                });
            }
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(PgIamError::InvalidInput {
                field: "refresh_expires_at",
            });
        }
        (None, None) => {}
    }
    Ok(())
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
struct AccountDbRow {
    principal_id: String,
    principal_kind: String,
    status: String,
    version: i64,
    auth_version: i64,
    revocation_watermark_ms: Option<i64>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for AccountDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            principal_id: row.try_get("principal_id")?,
            principal_kind: row.try_get("principal_kind")?,
            status: row.try_get("status")?,
            version: row.try_get("version")?,
            auth_version: row.try_get("auth_version")?,
            revocation_watermark_ms: row.try_get("revocation_watermark_ms")?,
            created_at_ms: row.try_get("created_at_ms")?,
            updated_at_ms: row.try_get("updated_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
fn decode_account_row(row: AccountDbRow) -> Result<AccountRecord, PgIamError> {
    let principal_id = decode_principal_id(ACCOUNTS_TABLE_NAME, &row.principal_id)?;
    let kind = PrincipalKind::parse(&row.principal_kind).ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            ACCOUNTS_TABLE_NAME,
            "principal_kind",
            format!("unrecognized principal_kind `{}`", row.principal_kind),
        ))
    })?;
    let status = AccountStatus::parse(&row.status).ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            ACCOUNTS_TABLE_NAME,
            "status",
            format!("unrecognized account status `{}`", row.status),
        ))
    })?;
    let version = decode_positive_u64(ACCOUNTS_TABLE_NAME, "version", row.version)?;
    let auth_version = decode_positive_u64(ACCOUNTS_TABLE_NAME, "auth_version", row.auth_version)?;

    Ok(AccountRecord {
        principal_id,
        kind,
        status,
        version,
        auth_version,
        revocation_watermark: row.revocation_watermark_ms.map(EpochMs),
        created_at: EpochMs(row.created_at_ms),
        updated_at: EpochMs(row.updated_at_ms),
    })
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
struct AccessSessionDbRow {
    session_id: String,
    principal_id: String,
    issuer: String,
    application: String,
    environment: String,
    session_auth_version: i64,
    issued_at_ms: i64,
    access_expires_at_ms: i64,
    absolute_expires_at_ms: Option<i64>,
    revoked: bool,
    revoked_at_ms: Option<i64>,
    principal_kind: String,
    status: String,
    account_version: i64,
    account_auth_version: i64,
    revocation_watermark_ms: Option<i64>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for AccessSessionDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            session_id: row.try_get("session_id")?,
            principal_id: row.try_get("principal_id")?,
            issuer: row.try_get("issuer")?,
            application: row.try_get("application")?,
            environment: row.try_get("environment")?,
            session_auth_version: row.try_get("session_auth_version")?,
            issued_at_ms: row.try_get("issued_at_ms")?,
            access_expires_at_ms: row.try_get("access_expires_at_ms")?,
            absolute_expires_at_ms: row.try_get("absolute_expires_at_ms")?,
            revoked: row.try_get("revoked")?,
            revoked_at_ms: row.try_get("revoked_at_ms")?,
            principal_kind: row.try_get("principal_kind")?,
            status: row.try_get("status")?,
            account_version: row.try_get("account_version")?,
            account_auth_version: row.try_get("account_auth_version")?,
            revocation_watermark_ms: row.try_get("revocation_watermark_ms")?,
            created_at_ms: row.try_get("created_at_ms")?,
            updated_at_ms: row.try_get("updated_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
fn evaluate_decoded_access_row(
    row: AccessSessionDbRow,
    expected_binding: IdentityBinding<'_>,
    source: PrincipalSource,
    now: EpochMs,
) -> Result<VerifiedIdentity, PgIamError> {
    let account = decode_account_row(AccountDbRow {
        principal_id: row.principal_id,
        principal_kind: row.principal_kind,
        status: row.status,
        version: row.account_version,
        auth_version: row.account_auth_version,
        revocation_watermark_ms: row.revocation_watermark_ms,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
    })?;
    let session_auth_version = decode_positive_u64(
        SESSIONS_TABLE_NAME,
        "auth_version",
        row.session_auth_version,
    )?;

    let session_record = AccessSessionRecord {
        session_id: row.session_id,
        subject_id: account.principal_id.as_str().to_owned(),
        subject_active: account.status.is_active(),
        revoked: row.revoked
            || row.revoked_at_ms.is_some()
            || session_auth_version != account.auth_version,
        issued_at_ms: row.issued_at_ms,
        min_issued_at_ms: account.revocation_watermark.map(EpochMs::as_ms),
        access_expires_at_ms: row.access_expires_at_ms,
        absolute_expires_at_ms: row.absolute_expires_at_ms,
    };
    let fact = IdentityFact {
        session: Some(&session_record),
        binding: IdentityBinding::new(&row.issuer, &row.application, &row.environment),
        principal_kind: account.kind,
        source,
        revocation_watermark: account.revocation_watermark,
    };
    evaluate_identity(&fact, expected_binding, now).map_err(PgIamError::Identity)
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
struct RefreshSessionDbRow {
    session_id: String,
    principal_id: String,
    issuer: String,
    application: String,
    environment: String,
    session_auth_version: i64,
    current_refresh_hash: Option<String>,
    previous_refresh_hash: Option<String>,
    issued_at_ms: i64,
    refresh_expires_at_ms: Option<i64>,
    absolute_expires_at_ms: Option<i64>,
    revoked: bool,
    revoked_at_ms: Option<i64>,
    principal_kind: String,
    status: String,
    account_version: i64,
    account_auth_version: i64,
    revocation_watermark_ms: Option<i64>,
    created_at_ms: i64,
    updated_at_ms: i64,
}

#[cfg(feature = "iam-identity")]
impl<'r> FromRow<'r, PgRow> for RefreshSessionDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            session_id: row.try_get("session_id")?,
            principal_id: row.try_get("principal_id")?,
            issuer: row.try_get("issuer")?,
            application: row.try_get("application")?,
            environment: row.try_get("environment")?,
            session_auth_version: row.try_get("session_auth_version")?,
            current_refresh_hash: row.try_get("current_refresh_hash")?,
            previous_refresh_hash: row.try_get("previous_refresh_hash")?,
            issued_at_ms: row.try_get("issued_at_ms")?,
            refresh_expires_at_ms: row.try_get("refresh_expires_at_ms")?,
            absolute_expires_at_ms: row.try_get("absolute_expires_at_ms")?,
            revoked: row.try_get("revoked")?,
            revoked_at_ms: row.try_get("revoked_at_ms")?,
            principal_kind: row.try_get("principal_kind")?,
            status: row.try_get("status")?,
            account_version: row.try_get("account_version")?,
            account_auth_version: row.try_get("account_auth_version")?,
            revocation_watermark_ms: row.try_get("revocation_watermark_ms")?,
            created_at_ms: row.try_get("created_at_ms")?,
            updated_at_ms: row.try_get("updated_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-identity")]
#[derive(Debug, Clone)]
struct OwnedIdentityBinding {
    issuer: String,
    application: String,
    environment: String,
}

#[cfg(feature = "iam-identity")]
impl OwnedIdentityBinding {
    fn verify_against(&self, expected: IdentityBinding<'_>) -> Result<(), IdentityRejectReason> {
        IdentityBinding::new(&self.issuer, &self.application, &self.environment)
            .verify_against(expected)
    }
}

#[cfg(feature = "iam-identity")]
fn decode_refresh_session_row(
    row: RefreshSessionDbRow,
) -> Result<(AccountRecord, RefreshSessionRecord, OwnedIdentityBinding), PgIamError> {
    let account = decode_account_row(AccountDbRow {
        principal_id: row.principal_id,
        principal_kind: row.principal_kind,
        status: row.status,
        version: row.account_version,
        auth_version: row.account_auth_version,
        revocation_watermark_ms: row.revocation_watermark_ms,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
    })?;
    let session_auth_version = decode_positive_u64(
        SESSIONS_TABLE_NAME,
        "auth_version",
        row.session_auth_version,
    )?;

    let current_refresh_hash = row.current_refresh_hash.ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "current_refresh_hash",
            "matched refresh session is missing current_refresh_hash",
        ))
    })?;
    let refresh_expires_at_ms = row.refresh_expires_at_ms.ok_or_else(|| {
        PgIamError::Corrupt(DataIntegrityError::new(
            SESSIONS_TABLE_NAME,
            "refresh_expires_at_ms",
            "matched refresh session is missing refresh_expires_at_ms",
        ))
    })?;

    let refresh_record = RefreshSessionRecord {
        session_id: row.session_id,
        subject_id: account.principal_id.as_str().to_owned(),
        subject_active: account.status.is_active(),
        revoked: row.revoked
            || row.revoked_at_ms.is_some()
            || session_auth_version != account.auth_version,
        current_refresh_hash,
        previous_refresh_hash: row.previous_refresh_hash,
        presented_token_consumed: false,
        issued_at_ms: row.issued_at_ms,
        min_issued_at_ms: account.revocation_watermark.map(EpochMs::as_ms),
        refresh_expires_at_ms,
        absolute_expires_at_ms: row.absolute_expires_at_ms,
    };
    let binding = OwnedIdentityBinding {
        issuer: row.issuer,
        application: row.application,
        environment: row.environment,
    };
    Ok((account, refresh_record, binding))
}

#[cfg(feature = "iam-access")]
fn validate_authz_audit_limit(limit: i64) -> Result<(), PgIamError> {
    if (1..=MAX_AUTHZ_AUDIT_LIST_LIMIT).contains(&limit) {
        Ok(())
    } else {
        Err(PgIamError::InvalidInput { field: "limit" })
    }
}

#[cfg(feature = "iam-access")]
fn validate_authz_audit_input(
    event_id: Uuid,
    record: &AuthzAuditRecord,
) -> Result<(bool, Option<&str>), PgIamError> {
    if event_id.is_nil() {
        return Err(PgIamError::InvalidInput { field: "event_id" });
    }
    if !is_valid_token(&record.actor_id) {
        return Err(PgIamError::InvalidInput { field: "actor_id" });
    }
    if PrincipalSource::parse(&record.actor_source).is_none() {
        return Err(PgIamError::InvalidInput {
            field: "actor_source",
        });
    }
    if !is_valid_token(&record.target_scope_kind) {
        return Err(PgIamError::InvalidInput {
            field: "target_scope_kind",
        });
    }
    if record
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(PgIamError::InvalidInput {
            field: "target_scope_id",
        });
    }
    if !is_valid_token(&record.action) {
        return Err(PgIamError::InvalidInput { field: "action" });
    }
    for (field, value) in [
        ("delegation_id", record.delegation_id.as_deref()),
        ("delegator_id", record.delegator_id.as_deref()),
        ("execution_id", record.execution_id.as_deref()),
        ("task_name", record.task_name.as_deref()),
        ("correlation_id", record.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(PgIamError::InvalidInput { field });
        }
    }
    match &record.outcome {
        AuthzOutcome::Allowed => Ok((true, None)),
        AuthzOutcome::Denied { reason_code } => {
            if !is_valid_token(reason_code) {
                return Err(PgIamError::InvalidInput {
                    field: "deny_reason_code",
                });
            }
            Ok((false, Some(reason_code.as_str())))
        }
    }
}

#[cfg(feature = "iam-access")]
#[derive(Debug, Clone)]
struct AuthzAuditDbRow {
    event_id: Uuid,
    actor_id: String,
    actor_source: String,
    target_scope_kind: String,
    target_scope_id: Option<String>,
    action: String,
    allowed: bool,
    deny_reason_code: Option<String>,
    delegation_id: Option<String>,
    delegator_id: Option<String>,
    execution_id: Option<String>,
    task_name: Option<String>,
    correlation_id: Option<String>,
    oauth_constrained: bool,
    occurred_at_ms: i64,
}

#[cfg(feature = "iam-access")]
impl<'r> FromRow<'r, PgRow> for AuthzAuditDbRow {
    fn from_row(row: &'r PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            event_id: row.try_get("event_id")?,
            actor_id: row.try_get("actor_id")?,
            actor_source: row.try_get("actor_source")?,
            target_scope_kind: row.try_get("target_scope_kind")?,
            target_scope_id: row.try_get("target_scope_id")?,
            action: row.try_get("action")?,
            allowed: row.try_get("allowed")?,
            deny_reason_code: row.try_get("deny_reason_code")?,
            delegation_id: row.try_get("delegation_id")?,
            delegator_id: row.try_get("delegator_id")?,
            execution_id: row.try_get("execution_id")?,
            task_name: row.try_get("task_name")?,
            correlation_id: row.try_get("correlation_id")?,
            oauth_constrained: row.try_get("oauth_constrained")?,
            occurred_at_ms: row.try_get("occurred_at_ms")?,
        })
    }
}

#[cfg(feature = "iam-access")]
fn decode_authz_audit_row(row: AuthzAuditDbRow) -> Result<(Uuid, AuthzAuditRecord), PgIamError> {
    if row.event_id.is_nil() {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "event_id",
            "stored event_id must not be nil",
        )));
    }
    if !is_valid_token(&row.actor_id) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "actor_id",
            "stored actor_id is blank or contains disallowed characters",
        )));
    }
    if PrincipalSource::parse(&row.actor_source).is_none() {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "actor_source",
            format!("unrecognized actor_source `{}`", row.actor_source),
        )));
    }
    if !is_valid_token(&row.target_scope_kind) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "target_scope_kind",
            "stored target_scope_kind is blank or contains disallowed characters",
        )));
    }
    if row
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "target_scope_id",
            "stored target_scope_id is blank or contains disallowed characters",
        )));
    }
    if !is_valid_token(&row.action) {
        return Err(PgIamError::Corrupt(DataIntegrityError::new(
            AUTHZ_AUDIT_TABLE_NAME,
            "action",
            "stored action is blank or contains disallowed characters",
        )));
    }
    for (field, value) in [
        ("delegation_id", row.delegation_id.as_deref()),
        ("delegator_id", row.delegator_id.as_deref()),
        ("execution_id", row.execution_id.as_deref()),
        ("task_name", row.task_name.as_deref()),
        ("correlation_id", row.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                field,
                "stored optional audit field is blank or contains disallowed characters",
            )));
        }
    }

    let outcome = match (row.allowed, row.deny_reason_code) {
        (true, None) => AuthzOutcome::Allowed,
        (true, Some(_)) => {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                "deny_reason_code",
                "allowed audit event must not store deny_reason_code",
            )));
        }
        (false, Some(reason_code)) if is_valid_token(&reason_code) => {
            AuthzOutcome::Denied { reason_code }
        }
        (false, _) => {
            return Err(PgIamError::Corrupt(DataIntegrityError::new(
                AUTHZ_AUDIT_TABLE_NAME,
                "deny_reason_code",
                "denied audit event must store a valid deny_reason_code",
            )));
        }
    };

    Ok((
        row.event_id,
        AuthzAuditRecord {
            actor_id: row.actor_id,
            actor_source: row.actor_source,
            target_scope_kind: row.target_scope_kind,
            target_scope_id: row.target_scope_id,
            action: row.action,
            outcome,
            delegation_id: row.delegation_id,
            delegator_id: row.delegator_id,
            execution_id: row.execution_id,
            task_name: row.task_name,
            correlation_id: row.correlation_id,
            oauth_constrained: row.oauth_constrained,
            occurred_at: EpochMs(row.occurred_at_ms),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_validates_schema_identifier_and_rejects_injection() {
        let store = PgIamStore::new("iam_app").expect("valid schema");
        assert_eq!(store.schema(), "iam_app");
        assert_eq!(
            store.accounts_table().qualified_name(),
            "iam_app.iam_accounts"
        );
        assert_eq!(
            store.external_identities_table().qualified_name(),
            "iam_app.iam_external_identities"
        );
        assert_eq!(
            store.sessions_table().qualified_name(),
            "iam_app.iam_sessions"
        );
        assert_eq!(
            store.authz_audit_table().qualified_name(),
            "iam_app.iam_authz_audit_events"
        );

        let overlong = "a".repeat(crate::MAX_PG_IDENTIFIER_LEN + 1);
        for bad in [
            "",
            "IAM",
            "1schema",
            "iam-app",
            "iam.app",
            "iam; DROP TABLE x",
            "\"iam\"",
            " iam",
            &overlong,
        ] {
            let err = PgIamStore::new(bad).expect_err("invalid schema must fail");
            assert!(
                matches!(err, PgIamError::InvalidSchema { .. }),
                "expected InvalidSchema for `{bad}`, got {err:?}"
            );
            assert_eq!(err.retry_class(), RetryClass::Permanent);
        }
    }

    #[cfg(feature = "iam-identity")]
    #[test]
    fn identity_ddl_is_schema_qualified_and_complete() {
        let store = PgIamStore::new("iam_core").expect("valid schema");
        let ddl = store.identity_schema_ddl();
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS \"iam_core\".\"iam_accounts\""));
        assert!(ddl.contains("version bigint NOT NULL CHECK (version >= 1)"));
        assert!(ddl.contains("auth_version bigint NOT NULL CHECK (auth_version >= 1)"));
        assert!(
            ddl.contains("CREATE TABLE IF NOT EXISTS \"iam_core\".\"iam_external_identities\"")
        );
        assert!(ddl.contains("REFERENCES \"iam_core\".\"iam_accounts\"(principal_id)"));
        assert!(ddl.contains("PRIMARY KEY (provider, tenant_or_app, external_subject)"));
        assert!(ddl.contains("ON \"iam_core\".\"iam_external_identities\" (principal_id)"));
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS \"iam_core\".\"iam_sessions\""));
        assert!(ddl.contains("access_token_hash text NOT NULL UNIQUE"));
        assert!(ddl.contains("current_refresh_hash text UNIQUE"));
        assert!(ddl.contains("ON \"iam_core\".\"iam_sessions\" (principal_id, revoked)"));
    }

    #[cfg(feature = "iam-identity")]
    #[test]
    fn account_and_session_row_decoding_fails_closed_on_corrupt_rows() {
        let valid_acct = AccountDbRow {
            principal_id: "acct-42".to_owned(),
            principal_kind: "user".to_owned(),
            status: "active".to_owned(),
            version: 2,
            auth_version: 3,
            revocation_watermark_ms: Some(10_000),
            created_at_ms: 1_000,
            updated_at_ms: 10_000,
        };
        let decoded = decode_account_row(valid_acct.clone()).expect("valid account row");
        assert_eq!(decoded.principal_id.as_str(), "acct-42");
        assert_eq!(decoded.kind, PrincipalKind::User);
        assert_eq!(decoded.status, AccountStatus::Active);
        assert_eq!(decoded.version, 2);
        assert_eq!(decoded.auth_version, 3);
        assert_eq!(decoded.revocation_watermark, Some(EpochMs(10_000)));

        let bad_accounts = [
            AccountDbRow {
                principal_id: " acct-42 ".to_owned(),
                ..valid_acct.clone()
            },
            AccountDbRow {
                principal_kind: "robot".to_owned(),
                ..valid_acct.clone()
            },
            AccountDbRow {
                status: "deleted".to_owned(),
                ..valid_acct.clone()
            },
            AccountDbRow {
                version: 0,
                ..valid_acct.clone()
            },
            AccountDbRow {
                auth_version: -1,
                ..valid_acct
            },
        ];
        for bad in bad_accounts {
            let err = decode_account_row(bad).expect_err("corrupt account must fail");
            assert!(matches!(err, PgIamError::Corrupt(_)));
            assert_eq!(err.retry_class(), RetryClass::Permanent);
        }

        // Stale session auth_version causes evaluate_decoded_access_row to reject as Revoked.
        let binding = IdentityBinding::new("https://id.example", "api", "prod");
        let base_access = AccessSessionDbRow {
            session_id: "sess-1".to_owned(),
            principal_id: "acct-42".to_owned(),
            issuer: "https://id.example".to_owned(),
            application: "api".to_owned(),
            environment: "prod".to_owned(),
            session_auth_version: 2,
            issued_at_ms: 5_000,
            access_expires_at_ms: 50_000,
            absolute_expires_at_ms: None,
            revoked: false,
            revoked_at_ms: None,
            principal_kind: "user".to_owned(),
            status: "active".to_owned(),
            account_version: 2,
            account_auth_version: 2,
            revocation_watermark_ms: Some(5_000),
            created_at_ms: 1_000,
            updated_at_ms: 5_000,
        };
        let verified = evaluate_decoded_access_row(
            base_access.clone(),
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs(10_000),
        )
        .expect("active session must verify");
        assert_eq!(verified.principal().id.as_str(), "acct-42");

        let stale_auth_ver = AccessSessionDbRow {
            session_auth_version: 1,
            ..base_access.clone()
        };
        let stale_err = evaluate_decoded_access_row(
            stale_auth_ver,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs(10_000),
        )
        .expect_err("stale auth_version must be rejected");
        assert!(matches!(
            stale_err,
            PgIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));

        let corrupt_auth_ver = AccessSessionDbRow {
            session_auth_version: 0,
            ..base_access
        };
        let corrupt_err = evaluate_decoded_access_row(
            corrupt_auth_ver,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs(10_000),
        )
        .expect_err("zero session auth_version must fail as Corrupt");
        assert!(matches!(corrupt_err, PgIamError::Corrupt(_)));

        // Refresh row missing current_refresh_hash or refresh_expires_at_ms fails closed as Corrupt.
        let base_refresh = RefreshSessionDbRow {
            session_id: "sess-1".to_owned(),
            principal_id: "acct-42".to_owned(),
            issuer: "https://id.example".to_owned(),
            application: "api".to_owned(),
            environment: "prod".to_owned(),
            session_auth_version: 1,
            current_refresh_hash: Some("hash-cur".to_owned()),
            previous_refresh_hash: None,
            issued_at_ms: 1_000,
            refresh_expires_at_ms: Some(10_000),
            absolute_expires_at_ms: None,
            revoked: false,
            revoked_at_ms: None,
            principal_kind: "user".to_owned(),
            status: "active".to_owned(),
            account_version: 1,
            account_auth_version: 1,
            revocation_watermark_ms: None,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        };
        assert!(decode_refresh_session_row(base_refresh.clone()).is_ok());
        assert!(matches!(
            decode_refresh_session_row(RefreshSessionDbRow {
                current_refresh_hash: None,
                ..base_refresh.clone()
            }),
            Err(PgIamError::Corrupt(_))
        ));
        assert!(matches!(
            decode_refresh_session_row(RefreshSessionDbRow {
                refresh_expires_at_ms: None,
                ..base_refresh
            }),
            Err(PgIamError::Corrupt(_))
        ));
    }

    #[cfg(feature = "iam-identity")]
    #[test]
    fn new_session_validation_and_debug_redaction() {
        let pid = PrincipalId::parse("acct-1").expect("valid principal id");
        let valid = NewPgSession {
            session_id: "sess-1",
            principal_id: &pid,
            binding: IdentityBinding::new("https://id.example", "api", "prod"),
            auth_version: 1,
            access_token_hash: "secret_access_digest_hex",
            refresh_token_hash: Some("secret_refresh_digest_hex"),
            issued_at: EpochMs(1_000),
            access_expires_at: EpochMs(5_000),
            refresh_expires_at: Some(EpochMs(10_000)),
            absolute_expires_at: Some(EpochMs(20_000)),
        };
        assert!(validate_new_session(&valid).is_ok());

        let debug = format!("{valid:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("secret_access_digest_hex"));
        assert!(!debug.contains("secret_refresh_digest_hex"));

        let mismatched_refresh = NewPgSession {
            refresh_expires_at: None,
            ..valid
        };
        assert!(matches!(
            validate_new_session(&mismatched_refresh),
            Err(PgIamError::InvalidInput {
                field: "refresh_expires_at"
            })
        ));
        let inverted_expiry = NewPgSession {
            access_expires_at: EpochMs(999),
            ..valid
        };
        assert!(matches!(
            validate_new_session(&inverted_expiry),
            Err(PgIamError::InvalidInput {
                field: "access_expires_at"
            })
        ));
    }

    #[cfg(feature = "iam-access")]
    #[test]
    fn authz_audit_ddl_limit_validation_and_corrupt_row_decoding() {
        let store = PgIamStore::new("iam_audit").expect("valid schema");
        let ddl = store.authz_audit_schema_ddl();
        assert!(
            ddl.contains("CREATE TABLE IF NOT EXISTS \"iam_audit\".\"iam_authz_audit_events\"")
        );
        assert!(ddl.contains("event_id uuid PRIMARY KEY"));
        assert!(ddl.contains("ON \"iam_audit\".\"iam_authz_audit_events\" (occurred_at_ms)"));
        assert!(
            ddl.contains("ON \"iam_audit\".\"iam_authz_audit_events\" (actor_id, occurred_at_ms)")
        );

        assert!(validate_authz_audit_limit(1).is_ok());
        assert!(validate_authz_audit_limit(MAX_AUTHZ_AUDIT_LIST_LIMIT).is_ok());
        for bad_limit in [i64::MIN, -1, 0, MAX_AUTHZ_AUDIT_LIST_LIMIT + 1, i64::MAX] {
            assert!(matches!(
                validate_authz_audit_limit(bad_limit),
                Err(PgIamError::InvalidInput { field: "limit" })
            ));
        }

        let id = Uuid::from_u128(99);
        let valid_allow = AuthzAuditDbRow {
            event_id: id,
            actor_id: "u-1".to_owned(),
            actor_source: "opaque_session".to_owned(),
            target_scope_kind: "global".to_owned(),
            target_scope_id: None,
            action: "tenant.read".to_owned(),
            allowed: true,
            deny_reason_code: None,
            delegation_id: None,
            delegator_id: None,
            execution_id: None,
            task_name: None,
            correlation_id: Some("corr-1".to_owned()),
            oauth_constrained: false,
            occurred_at_ms: 42_000,
        };
        let (decoded_id, decoded_rec) =
            decode_authz_audit_row(valid_allow.clone()).expect("valid allow row");
        assert_eq!(decoded_id, id);
        assert_eq!(decoded_rec.outcome, AuthzOutcome::Allowed);
        assert!(validate_authz_audit_input(id, &decoded_rec).is_ok());

        let valid_deny = AuthzAuditDbRow {
            allowed: false,
            deny_reason_code: Some("NO_MATCHING_GRANT".to_owned()),
            ..valid_allow.clone()
        };
        let (_, decoded_deny) = decode_authz_audit_row(valid_deny).expect("valid deny row");
        assert_eq!(
            decoded_deny.outcome,
            AuthzOutcome::Denied {
                reason_code: "NO_MATCHING_GRANT".to_owned()
            }
        );

        let corrupt_rows = [
            AuthzAuditDbRow {
                event_id: Uuid::nil(),
                ..valid_allow.clone()
            },
            AuthzAuditDbRow {
                actor_id: "  ".to_owned(),
                ..valid_allow.clone()
            },
            AuthzAuditDbRow {
                actor_source: "magic_header".to_owned(),
                ..valid_allow.clone()
            },
            AuthzAuditDbRow {
                allowed: true,
                deny_reason_code: Some("SHOULD_NOT_EXIST".to_owned()),
                ..valid_allow.clone()
            },
            AuthzAuditDbRow {
                allowed: false,
                deny_reason_code: None,
                ..valid_allow.clone()
            },
            AuthzAuditDbRow {
                allowed: false,
                deny_reason_code: Some(" ".to_owned()),
                ..valid_allow
            },
        ];
        for bad in corrupt_rows {
            let err = decode_authz_audit_row(bad).expect_err("corrupt audit row must fail");
            assert!(matches!(err, PgIamError::Corrupt(_)));
            assert_eq!(err.retry_class(), RetryClass::Permanent);
        }
    }
}

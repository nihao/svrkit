//! Schema-qualified PostgreSQL IAM persistence adapter for accounts, external identity links,
//! opaque access/refresh sessions (with RFC 9700 rotation & replay revocation), and authorization
//! audit events.
//!
//! All SQL statements reference schema-qualified tables (`"{schema}"."{table}"` validated via
//! [`QualifiedTable`]) so every operation runs cleanly under
//! [`svrkit_postgres::PgPoolConfig::hardened`] (`search_path = pg_catalog`).
//!
//! # Security, Lock Ordering & Transaction Contracts
//! - Raw access and refresh tokens are **never** stored; callers must pass pre-hashed digests
//!   (for example, via `crate::hash_opaque_token`).
//! - DDL is explicit and caller-owned via `identity_schema_ddl` and `authz_audit_schema_ddl`
//!   (no hidden migrations on connect).
//! - All pure domain decisions delegate to `svrkit_iam`.
//! - **Canonical cross-table lock ordering**: every multi-table write path acquires row locks in
//!   strict `iam_accounts` (`FOR SHARE` / `FOR UPDATE`) → `iam_sessions` (`ORDER BY session_id ASC
//!   FOR UPDATE`) order to eliminate concurrent disable/rotation TOCTOU and lock-order deadlocks.
//! - **Least-privilege role note**: PostgreSQL `SELECT ... FOR SHARE` / `FOR UPDATE` requires
//!   `UPDATE` privilege on the locked table, so `iam_accounts` and `iam_sessions` must be listed
//!   in [`svrkit_postgres::RuntimeRolePolicy::mutable_tables`].
//! - When `rotate_refresh_token_hash` returns `Ok(PgRefreshOutcome::FamilyRevoked { .. })`, the
//!   session family has been revoked inside the caller's transaction; callers **MUST commit** that
//!   transaction before rejecting the client so RFC 9700 replay revocation persists.

#[cfg(feature = "access")]
mod audit;
mod codec;
mod ddl;
#[cfg(feature = "identity")]
mod identity;
mod port_impl;

use svrkit_core::{ClassifyRetry, DataIntegrityError, RetryClass, contains_corrupt_fact};
use thiserror::Error;

#[cfg(feature = "access")]
pub use audit::MAX_AUTHZ_AUDIT_LIST_LIMIT;
#[cfg(feature = "identity")]
pub use identity::{NewPgSession, PgRefreshOutcome};
pub use port_impl::PgIamPoolStore;

#[cfg(feature = "identity")]
use crate::account::AccountError;
#[cfg(feature = "identity")]
use crate::identity::IdentityRejectReason;
#[cfg(feature = "identity")]
use crate::identity::SessionRejectReason;

use svrkit_postgres::QualifiedTable;
use svrkit_postgres::classify_sqlx_error;

pub(super) const ACCOUNTS_TABLE_NAME: &str = "iam_accounts";
pub(super) const EXTERNAL_IDENTITIES_TABLE_NAME: &str = "iam_external_identities";
pub(super) const SESSIONS_TABLE_NAME: &str = "iam_sessions";
pub(super) const AUTHZ_AUDIT_TABLE_NAME: &str = "iam_authz_audit_events";

pub(super) const SQLSTATE_UNIQUE_VIOLATION: &str = "23505";
#[cfg(feature = "identity")]
pub(super) const SQLSTATE_FOREIGN_KEY_VIOLATION: &str = "23503";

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
    #[cfg(feature = "identity")]
    #[error("account lifecycle error: {0}")]
    Account(#[from] AccountError),
    #[cfg(feature = "identity")]
    #[error("identity verification rejected: {0}")]
    Identity(#[from] IdentityRejectReason),
    #[cfg(feature = "identity")]
    #[error("session rejected: {0}")]
    Session(#[from] SessionRejectReason),
    #[error("corrupt IAM persisted fact: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL IAM database error: {0}")]
    Database(#[from] svrkit_postgres::sqlx::Error),
}

impl From<PgIamError> for svrkit_core::ApplicationError {
    fn from(err: PgIamError) -> Self {
        use svrkit_core::ErrorKind;
        match err {
            PgIamError::InvalidInput { field } => {
                Self::bad_request("INVALID_IAM_INPUT", "Invalid IAM input")
                    .with_detail(format!("invalid field `{field}`"))
            }
            PgIamError::NotFound { entity } => {
                Self::not_found("IAM_NOT_FOUND", format!("IAM {entity} not found"))
            }
            PgIamError::AlreadyExists { entity } => {
                Self::conflict("IAM_ALREADY_EXISTS", format!("IAM {entity} already exists"))
            }
            #[cfg(feature = "identity")]
            PgIamError::Account(err) => {
                Self::conflict("IAM_ACCOUNT_CONFLICT", "Account state conflict").with_source(err)
            }
            #[cfg(feature = "identity")]
            PgIamError::Identity(err) => {
                Self::unauthenticated("IAM_IDENTITY_REJECTED", "Authentication failed")
                    .with_source(err)
            }
            #[cfg(feature = "identity")]
            PgIamError::Session(err) => {
                Self::unauthenticated("IAM_SESSION_REJECTED", "Session invalid or expired")
                    .with_source(err)
            }
            PgIamError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgIamError::Database(raw) => match classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgIamError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgIamError::Database(raw))
                }
            },
            other @ PgIamError::InvalidSchema { .. } => Self::internal_with_source(other),
        }
    }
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
    pub(super) accounts_table: QualifiedTable,
    pub(super) external_identities_table: QualifiedTable,
    pub(super) sessions_table: QualifiedTable,
    pub(super) authz_audit_table: QualifiedTable,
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
}

pub(super) fn quoted_table(table: &QualifiedTable) -> String {
    format!("\"{}\".\"{}\"", table.schema(), table.table())
}

pub(super) use svrkit_core::is_valid_token;

pub(super) fn is_sqlstate(error: &svrkit_postgres::sqlx::Error, expected: &str) -> bool {
    error
        .as_database_error()
        .and_then(|err| err.code())
        .as_deref()
        == Some(expected)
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

        let overlong = "a".repeat(svrkit_postgres::MAX_PG_IDENTIFIER_LEN + 1);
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

    #[cfg(feature = "identity")]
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
        assert_eq!(
            ddl.matches("auth_version bigint NOT NULL CHECK (auth_version >= 1)")
                .count(),
            2
        );
    }

    #[cfg(feature = "identity")]
    #[test]
    fn account_and_session_row_decoding_fails_closed_on_corrupt_rows() {
        use crate::account::AccountStatus;
        use crate::identity::IdentityBinding;
        use crate::{PrincipalKind, PrincipalSource};
        use svrkit_core::EpochMs;

        use crate::postgres::codec::{
            AccessSessionDbRow, AccountDbRow, RefreshSessionOnlyDbRow, decode_account_row,
            decode_refresh_session_row, evaluate_decoded_access_row,
        };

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
        assert_eq!(
            decoded.revocation_watermark,
            Some(EpochMs::from_millis(10_000))
        );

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
            account_principal_id: Some("acct-42".to_owned()),
            principal_kind: Some("user".to_owned()),
            status: Some("active".to_owned()),
            account_version: Some(2),
            account_auth_version: Some(2),
            revocation_watermark_ms: Some(5_000),
            created_at_ms: Some(1_000),
            updated_at_ms: Some(5_000),
        };
        let verified = evaluate_decoded_access_row(
            base_access.clone(),
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(10_000),
        )
        .expect("active session must verify");
        assert_eq!(verified.principal().id.as_str(), "acct-42");

        // Orphaned session (LEFT JOIN missing account) must fail closed as Corrupt.
        let orphan_access = AccessSessionDbRow {
            account_principal_id: None,
            principal_kind: None,
            status: None,
            account_version: None,
            account_auth_version: None,
            created_at_ms: None,
            updated_at_ms: None,
            ..base_access.clone()
        };
        assert!(matches!(
            evaluate_decoded_access_row(
                orphan_access,
                binding,
                PrincipalSource::OpaqueSession,
                EpochMs::from_millis(10_000),
            ),
            Err(PgIamError::Corrupt(_))
        ));

        // Blank or control-char session_id must fail closed as Corrupt.
        for bad_sid in ["", "  ", "sess\nid"] {
            let bad_sid_row = AccessSessionDbRow {
                session_id: bad_sid.to_owned(),
                ..base_access.clone()
            };
            assert!(matches!(
                evaluate_decoded_access_row(
                    bad_sid_row,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(10_000),
                ),
                Err(PgIamError::Corrupt(_))
            ));
        }

        // Stale session auth_version causes evaluate_decoded_access_row to reject as Revoked.
        let stale_auth_ver = AccessSessionDbRow {
            session_auth_version: 1,
            ..base_access.clone()
        };
        let stale_err = evaluate_decoded_access_row(
            stale_auth_ver,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(10_000),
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
            EpochMs::from_millis(10_000),
        )
        .expect_err("zero session auth_version must fail as Corrupt");
        assert!(matches!(corrupt_err, PgIamError::Corrupt(_)));

        // Refresh row decoding checks missing columns, session_id validity, and consumed replay.
        let base_refresh = RefreshSessionOnlyDbRow {
            session_id: "sess-1".to_owned(),
            principal_id: "acct-42".to_owned(),
            issuer: "https://id.example".to_owned(),
            application: "api".to_owned(),
            environment: "prod".to_owned(),
            session_auth_version: 3,
            current_refresh_hash: Some("hash-cur".to_owned()),
            previous_refresh_hash: Some("hash-prev".to_owned()),
            issued_at_ms: 1_000,
            refresh_expires_at_ms: Some(10_000),
            absolute_expires_at_ms: None,
            revoked: false,
            revoked_at_ms: None,
        };
        let (rec, _) = decode_refresh_session_row(&decoded, base_refresh.clone(), "hash-cur")
            .expect("valid refresh");
        assert!(!rec.presented_token_consumed());

        // When a concurrent double-rotation moved both current and previous past the presented hash,
        // `presented_token_consumed` must be set to true so RFC 9700 revokes the family.
        let (double_rotated, _) =
            decode_refresh_session_row(&decoded, base_refresh.clone(), "hash-older")
                .expect("double-rotated decode");
        assert!(double_rotated.presented_token_consumed());

        assert!(matches!(
            decode_refresh_session_row(
                &decoded,
                RefreshSessionOnlyDbRow {
                    current_refresh_hash: None,
                    ..base_refresh.clone()
                },
                "hash-cur",
            ),
            Err(PgIamError::Corrupt(_))
        ));
        assert!(matches!(
            decode_refresh_session_row(
                &decoded,
                RefreshSessionOnlyDbRow {
                    refresh_expires_at_ms: None,
                    ..base_refresh.clone()
                },
                "hash-cur",
            ),
            Err(PgIamError::Corrupt(_))
        ));
        assert!(matches!(
            decode_refresh_session_row(
                &decoded,
                RefreshSessionOnlyDbRow {
                    session_id: "bad\nid".to_owned(),
                    ..base_refresh
                },
                "hash-cur",
            ),
            Err(PgIamError::Corrupt(_))
        ));
    }

    #[cfg(feature = "identity")]
    #[test]
    fn new_session_validation_and_debug_redaction() {
        use crate::PrincipalId;
        use crate::identity::IdentityBinding;
        use svrkit_core::EpochMs;

        use crate::postgres::identity::validate_new_session;

        let pid = PrincipalId::parse("acct-1").expect("valid principal id");
        let valid = NewPgSession {
            session_id: "sess-1",
            principal_id: &pid,
            binding: IdentityBinding::new("https://id.example", "api", "prod"),
            auth_version: 1,
            access_token_hash: "secret_access_digest_hex",
            refresh_token_hash: Some("secret_refresh_digest_hex"),
            issued_at: EpochMs::from_millis(1_000),
            access_expires_at: EpochMs::from_millis(5_000),
            refresh_expires_at: Some(EpochMs::from_millis(10_000)),
            absolute_expires_at: Some(EpochMs::from_millis(20_000)),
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
        for zero_or_inverted in [EpochMs::from_millis(999), EpochMs::from_millis(1_000)] {
            let bad_access = NewPgSession {
                access_expires_at: zero_or_inverted,
                ..valid
            };
            assert!(matches!(
                validate_new_session(&bad_access),
                Err(PgIamError::InvalidInput {
                    field: "access_expires_at"
                })
            ));
            let bad_refresh = NewPgSession {
                refresh_expires_at: Some(zero_or_inverted),
                ..valid
            };
            assert!(matches!(
                validate_new_session(&bad_refresh),
                Err(PgIamError::InvalidInput {
                    field: "refresh_expires_at"
                })
            ));
            let bad_abs = NewPgSession {
                absolute_expires_at: Some(zero_or_inverted),
                ..valid
            };
            assert!(matches!(
                validate_new_session(&bad_abs),
                Err(PgIamError::InvalidInput {
                    field: "absolute_expires_at"
                })
            ));
        }
    }

    #[cfg(feature = "access")]
    #[test]
    fn authz_audit_ddl_limit_validation_and_corrupt_row_decoding() {
        use crate::audit::AuthzOutcome;
        use uuid::Uuid;

        use crate::postgres::audit::{validate_authz_audit_input, validate_authz_audit_limit};
        use crate::postgres::codec::{AuthzAuditDbRow, decode_authz_audit_row};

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

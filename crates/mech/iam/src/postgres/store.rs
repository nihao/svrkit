//! PostgreSQL IAM error type, store handle, and table-identifier helpers.

use svrkit_core::{ClassifyRetry, DataIntegrityError, RetryClass, contains_corrupt_fact};
use thiserror::Error;

#[cfg(feature = "identity")]
use crate::account::AccountError;
#[cfg(feature = "identity")]
use crate::identity::IdentityRejectReason;
#[cfg(feature = "identity")]
use crate::identity::SessionRejectReason;

use svrkit_postgres::QualifiedTable;
use svrkit_postgres::classify_sqlx_error;

pub(crate) const ACCOUNTS_TABLE_NAME: &str = "iam_accounts";
pub(crate) const EXTERNAL_IDENTITIES_TABLE_NAME: &str = "iam_external_identities";
pub(crate) const SESSIONS_TABLE_NAME: &str = "iam_sessions";
pub(crate) const AUTHZ_AUDIT_TABLE_NAME: &str = "iam_authz_audit_events";

pub(crate) const SQLSTATE_UNIQUE_VIOLATION: &str = "23505";
#[cfg(feature = "identity")]
pub(crate) const SQLSTATE_FOREIGN_KEY_VIOLATION: &str = "23503";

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
    pub(crate) accounts_table: QualifiedTable,
    pub(crate) external_identities_table: QualifiedTable,
    pub(crate) sessions_table: QualifiedTable,
    pub(crate) authz_audit_table: QualifiedTable,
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

pub(crate) fn quoted_table(table: &QualifiedTable) -> String {
    format!("\"{}\".\"{}\"", table.schema(), table.table())
}

pub(crate) fn is_sqlstate(error: &svrkit_postgres::sqlx::Error, expected: &str) -> bool {
    error
        .as_database_error()
        .and_then(|err| err.code())
        .as_deref()
        == Some(expected)
}

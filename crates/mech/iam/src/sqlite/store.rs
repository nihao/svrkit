//! SQLite IAM error type, store handle, and row decoding helpers.

use svrkit_core::{ClassifyRetry, DataIntegrityError, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{ErrorCode, Row, ffi};

#[cfg(feature = "identity")]
use crate::account::AccountError;
#[cfg(feature = "identity")]
use crate::identity::IdentityRejectReason;
#[cfg(feature = "identity")]
use crate::identity::SessionRejectReason;

use svrkit_sqlite::SqliteError;

pub(crate) fn corrupt_column(
    entity: &'static str,
    field: &'static str,
    err: impl std::fmt::Display,
) -> DataIntegrityError {
    DataIntegrityError::new(
        entity,
        field,
        format!("corrupt sqlite column `{field}`: {err}"),
    )
}

/// Protocol-agnostic error returned by SQLite IAM persistence operations.
///
/// Error messages never include raw tokens or token digests.
#[derive(Debug, thiserror::Error)]
pub enum SqliteIamError {
    /// Pure account lifecycle or standing validation failure.
    #[cfg(feature = "identity")]
    #[error("account error: {0}")]
    Account(#[from] AccountError),

    /// Pure identity-binding or access-session evaluation failure.
    #[cfg(feature = "identity")]
    #[error("identity verification rejected: {0}")]
    Identity(#[from] IdentityRejectReason),

    /// Pure session lifecycle or refresh rotation rejection.
    #[cfg(feature = "identity")]
    #[error("session rejected: {0}")]
    Session(#[from] SessionRejectReason),

    /// Referenced IAM entity does not exist.
    #[error("{entity} record not found")]
    NotFound { entity: &'static str },

    /// Unique constraint conflict for an IAM entity.
    #[error("{entity} record already exists")]
    AlreadyExists { entity: &'static str },

    /// Caller-supplied input failed pre-persistence validation.
    #[error("invalid IAM input for field `{field}`")]
    InvalidInput { field: &'static str },

    /// Persisted row violated schema or domain integrity invariants (fail-closed).
    #[error("{0}")]
    Corrupt(#[from] DataIntegrityError),

    /// Underlying SQLite adapter error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] SqliteError),
}

impl From<SqliteIamError> for svrkit_core::ApplicationError {
    fn from(err: SqliteIamError) -> Self {
        match err {
            SqliteIamError::InvalidInput { field } => {
                Self::bad_request("INVALID_IAM_INPUT", "Invalid IAM input")
                    .with_detail(format!("invalid field `{field}`"))
            }
            SqliteIamError::NotFound { entity } => {
                Self::not_found("IAM_NOT_FOUND", format!("IAM {entity} not found"))
            }
            SqliteIamError::AlreadyExists { entity } => {
                Self::conflict("IAM_ALREADY_EXISTS", format!("IAM {entity} already exists"))
            }
            #[cfg(feature = "identity")]
            SqliteIamError::Account(err) => {
                Self::conflict("IAM_ACCOUNT_CONFLICT", "Account state conflict").with_source(err)
            }
            #[cfg(feature = "identity")]
            SqliteIamError::Identity(err) => {
                Self::unauthenticated("IAM_IDENTITY_REJECTED", "Authentication failed")
                    .with_source(err)
            }
            #[cfg(feature = "identity")]
            SqliteIamError::Session(err) => {
                Self::unauthenticated("IAM_SESSION_REJECTED", "Session invalid or expired")
                    .with_source(err)
            }
            SqliteIamError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqliteIamError::Sqlite(err) => Self::from(err),
        }
    }
}

impl ClassifyRetry for SqliteIamError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Sqlite(err) => err.retry_class(),
            _ => RetryClass::Permanent,
        }
    }
}

/// Stateless value-typed SQLite IAM persistence store mirroring `PgIamStore`.
///
/// Exposes explicit schema DDL (`identity_schema_ddl`, `authz_audit_schema_ddl`) and
/// transactional persistence methods across `iam-identity` and `iam-access` features.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SqliteIamStore;

impl SqliteIamStore {
    /// Constructs a [`SqliteIamStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

pub(crate) fn decode_bool_flag(
    row: &Row<'_>,
    idx: usize,
    entity: &'static str,
    field: &'static str,
) -> Result<bool, SqliteIamError> {
    let raw: i64 = row
        .get(idx)
        .map_err(|err| corrupt_column(entity, field, err))?;
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(DataIntegrityError::new(
            entity,
            field,
            format!("stored boolean `{field}` value {other} must be 0 or 1"),
        )
        .into()),
    }
}

pub(crate) fn is_unique_constraint(err: &svrkit_sqlite::rusqlite::Error) -> bool {
    matches!(
        err,
        svrkit_sqlite::rusqlite::Error::SqliteFailure(ffi_err, _)
            if ffi_err.code == ErrorCode::ConstraintViolation
                && matches!(
                    ffi_err.extended_code,
                    ffi::SQLITE_CONSTRAINT_UNIQUE | ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                )
    )
}

//! Unified database error types, orphan-rule `sqlx::Error` classification, and semantic
//! [`ApplicationError`] convergence.

use std::error::Error;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use std::fmt;

#[cfg(any(feature = "sqlite", feature = "postgres"))]
use svrkit_core::classify_io_error_in_phase;
use svrkit_core::{
    ApplicationError, ClassifyRetry, CommitPhase, DataIntegrityError, ErrorKind, RetryClass,
    UnknownOutcomeError, classify_error_chain_in_phase, contains_corrupt_fact,
};
use thiserror::Error;

use crate::identifier::IdentifierError;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
use crate::sqlstate::{classify_sqlite_code_in_phase, classify_sqlstate_in_phase};

/// Local newtype around [`sqlx::Error`] enabling orphan-rule-compliant [`ClassifyRetry`]
/// implementations without violating Rust's coherence rules.
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[derive(Debug)]
pub struct DbSqlxError(pub sqlx::Error);

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl DbSqlxError {
    #[must_use]
    pub fn into_inner(self) -> sqlx::Error {
        self.0
    }

    #[must_use]
    pub const fn as_inner(&self) -> &sqlx::Error {
        &self.0
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl fmt::Display for DbSqlxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl Error for DbSqlxError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl From<sqlx::Error> for DbSqlxError {
    fn from(err: sqlx::Error) -> Self {
        Self(err)
    }
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
impl ClassifyRetry for DbSqlxError {
    fn retry_class(&self) -> RetryClass {
        classify_sqlx_error(&self.0)
    }
}

/// Unified database adapter error covering pool configuration, SQLite WAL & PostgreSQL session
/// hardening, migration verification, corrupt persisted rows, commit ambiguity, and `sqlx` driver
/// errors.
#[derive(Debug, Error)]
pub enum DbError {
    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),
    #[error("database backend unavailable: {0}")]
    UnsupportedBackend(&'static str),
    #[error(transparent)]
    Identifier(#[from] IdentifierError),
    #[error("SQLite WAL journal mode unavailable (got `{actual}`)")]
    WalModeUnavailable { actual: String },
    #[error("PostgreSQL session search_path is not pinned to expected configuration")]
    SearchPathNotPinned,
    #[error("PostgreSQL runtime role failed least-privilege verification: {violations:?}")]
    UnsafeRuntimeRole { violations: Vec<&'static str> },
    #[error("invalid persisted receipt code {code} (must be within 100..=599)")]
    InvalidReceiptCode { code: u16 },
    #[error("failed to serialize idempotency receipt payload: {0}")]
    ReceiptSerialization(#[source] serde_json::Error),
    #[error("corrupt persisted fact: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("transaction commit outcome is unknown: {0}")]
    UnknownCommitOutcome(#[source] UnknownOutcomeError),
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    #[error("database driver error: {0}")]
    Database(#[from] sqlx::Error),
    #[cfg(feature = "postgres")]
    #[error("PostgreSQL migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
}

impl DbError {
    /// Wraps a commit-stage [`sqlx::Error`], escalating ambiguous commit failures to
    /// [`Self::UnknownCommitOutcome`] so callers never blindly retry committed writes.
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    #[must_use]
    pub fn from_commit_error(err: sqlx::Error) -> Self {
        if classify_sqlx_error_in_phase(&err, CommitPhase::DuringCommit)
            == RetryClass::UnknownOutcome
        {
            return Self::UnknownCommitOutcome(UnknownOutcomeError::with_source(
                "transaction commit failed with ambiguous outcome",
                err,
            ));
        }
        Self::Database(err)
    }

    /// Returns `true` when this error represents a unique-constraint or primary-key violation
    /// on either SQLite (`2067` / `1555`) or PostgreSQL (`23505`).
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Self::Database(sqlx::Error::Database(db_err)) = self {
            if db_err.is_unique_violation() {
                return true;
            }
            if let Some(code) = db_err.code() {
                return matches!(code.as_ref(), "23505" | "2067" | "1555");
            }
        }
        false
    }

    /// Returns `true` when this error represents a foreign-key constraint violation on either
    /// SQLite (`787`) or PostgreSQL (`23503`).
    #[must_use]
    pub fn is_foreign_key_violation(&self) -> bool {
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Self::Database(sqlx::Error::Database(db_err)) = self {
            if db_err.is_foreign_key_violation() {
                return true;
            }
            if let Some(code) = db_err.code() {
                return matches!(code.as_ref(), "23503" | "787");
            }
        }
        false
    }

    /// Returns `true` when this error represents a `CHECK` constraint violation on either
    /// SQLite (`275`) or PostgreSQL (`23514`).
    #[must_use]
    pub fn is_check_violation(&self) -> bool {
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Self::Database(sqlx::Error::Database(db_err)) = self {
            if db_err.is_check_violation() {
                return true;
            }
            if let Some(code) = db_err.code() {
                return matches!(code.as_ref(), "23514" | "275");
            }
        }
        false
    }
}

impl ClassifyRetry for DbError {
    fn retry_class(&self) -> RetryClass {
        classify_db_error_chain_in_phase(self, CommitPhase::BeforeCommit)
    }
}

impl From<DbError> for ApplicationError {
    fn from(err: DbError) -> Self {
        if let DbError::Corrupt(fact) = err {
            return Self::corrupt_fact(fact);
        }
        if contains_corrupt_fact(&err) {
            return Self::corrupt_fact(DataIntegrityError::with_source(
                "db",
                "row",
                "corrupt persisted fact in database error chain",
                err,
            ));
        }
        match err.retry_class() {
            RetryClass::Transient => {
                Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                    .with_source(err)
            }
            RetryClass::Permanent | RetryClass::UnknownOutcome => {
                Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error").with_source(err)
            }
        }
    }
}

/// Classifies a [`sqlx::Error`] in [`CommitPhase::BeforeCommit`].
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[must_use]
pub fn classify_sqlx_error(err: &sqlx::Error) -> RetryClass {
    classify_sqlx_error_in_phase(err, CommitPhase::BeforeCommit)
}

/// Classifies a [`sqlx::Error`] accounting for [`CommitPhase`] (both PostgreSQL SQLSTATEs and
/// SQLite extended error codes).
#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[must_use]
pub fn classify_sqlx_error_in_phase(err: &sqlx::Error, phase: CommitPhase) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    match err {
        sqlx::Error::Database(db_err) => {
            let Some(code) = db_err.code() else {
                return RetryClass::Permanent;
            };
            let code_str = code.as_ref();
            if code_str.len() == 5 && code_str.bytes().all(|b| b.is_ascii_alphanumeric()) {
                classify_sqlstate_in_phase(code_str, phase)
            } else {
                classify_sqlite_code_in_phase(code_str, phase)
            }
        }
        sqlx::Error::PoolTimedOut => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::Io(io_err) => classify_io_error_in_phase(io_err, phase),
        sqlx::Error::Protocol(_) | sqlx::Error::Tls(_) => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::PoolClosed => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::ColumnDecode { .. }
        | sqlx::Error::Decode(_)
        | sqlx::Error::TypeNotFound { .. }
        | sqlx::Error::ColumnIndexOutOfBounds { .. }
        | sqlx::Error::ColumnNotFound(_)
        | sqlx::Error::RowNotFound
        | sqlx::Error::Configuration(_)
        | sqlx::Error::Migrate(_)
        | sqlx::Error::Encode(_)
        | sqlx::Error::BeginFailed
        | sqlx::Error::InvalidArgument(_)
        | sqlx::Error::InvalidSavePointStatement
        | sqlx::Error::WorkerCrashed => RetryClass::Permanent,
        _ => RetryClass::Permanent,
    }
}

/// Walks an arbitrary error chain classifying database/I/O/corrupt errors in `phase`.
#[must_use]
pub fn classify_db_error_chain_in_phase(
    err: &(dyn Error + 'static),
    phase: CommitPhase,
) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }

    let mut cur = Some(err);
    while let Some(cause) = cur {
        if cause.downcast_ref::<UnknownOutcomeError>().is_some() {
            return RetryClass::UnknownOutcome;
        }
        if let Some(db_err) = cause.downcast_ref::<DbError>() {
            match db_err {
                DbError::Corrupt(_) => return RetryClass::Permanent,
                DbError::UnknownCommitOutcome(_) => return RetryClass::UnknownOutcome,
                #[cfg(any(feature = "sqlite", feature = "postgres"))]
                DbError::Database(raw) => return classify_sqlx_error_in_phase(raw, phase),
                _ => return RetryClass::Permanent,
            }
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Some(sqlx_err) = cause.downcast_ref::<sqlx::Error>() {
            return classify_sqlx_error_in_phase(sqlx_err, phase);
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Some(wrapped) = cause.downcast_ref::<DbSqlxError>() {
            return classify_sqlx_error_in_phase(&wrapped.0, phase);
        }
        cur = cause.source();
    }

    classify_error_chain_in_phase(err, phase)
}

#[cfg(test)]
mod tests {
    use svrkit_core::ErrorExposure;

    use super::*;

    #[test]
    fn db_error_corrupt_fact_and_unknown_outcome_preserve_invariants() {
        let corrupt = DbError::Corrupt(DataIntegrityError::new("items", "id", "blank"));
        assert_eq!(corrupt.retry_class(), RetryClass::Permanent);
        let app = ApplicationError::from(corrupt);
        assert!(app.is_corrupt_fact());
        assert_eq!(app.exposure(), ErrorExposure::CorruptFact);

        let unknown = DbError::UnknownCommitOutcome(UnknownOutcomeError::new("lost conn"));
        assert_eq!(unknown.retry_class(), RetryClass::UnknownOutcome);
        let app_u = ApplicationError::from(unknown);
        assert_eq!(app_u.kind(), ErrorKind::Internal);
        assert_eq!(app_u.exposure(), ErrorExposure::RedactedInternal);
    }
}

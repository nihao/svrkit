//! SQLite adapter error types, [`ApplicationError`] conversion, and orphan-rule-compliant
//! retry classification.

use rusqlite::ErrorCode;
use svrkit_core::{
    ApplicationError, ClassifyRetry, CommitPhase, CorruptFact, RetryClass, UnknownOutcomeError,
    contains_corrupt_fact,
};

/// Errors produced by the SQLite connection pool, migration runner, and transaction wrappers.
#[derive(Debug, thiserror::Error)]
pub enum SqliteError {
    #[error("sqlite driver error: {0}")]
    Rusqlite(#[from] rusqlite::Error),

    #[error("sqlite commit outcome unknown: {0}")]
    CommitOutcomeUnknown(#[source] rusqlite::Error),

    #[error("{0}")]
    CorruptFact(#[from] CorruptFact),

    #[error("invalid sqlite configuration: {0}")]
    InvalidConfig(String),

    #[error("sqlite WAL journal mode unavailable: reported `{actual}`")]
    WalModeUnavailable { actual: String },

    #[error("sqlite blocking offload task failed: {0}")]
    BlockingTaskFailed(String),
}

impl SqliteError {
    /// Converts a `tx.commit()` rusqlite error into either [`Self::CommitOutcomeUnknown`]
    /// (when commit persistence is uncertain) or [`Self::Rusqlite`].
    #[must_use]
    pub fn from_commit_error(err: rusqlite::Error) -> Self {
        if classify_rusqlite_error_in_phase(&err, CommitPhase::DuringCommit).is_unknown_outcome() {
            Self::CommitOutcomeUnknown(err)
        } else {
            Self::Rusqlite(err)
        }
    }

    /// Returns `true` when this error represents or wraps a [`CorruptFact`].
    #[must_use]
    pub fn is_corrupt_fact(&self) -> bool {
        matches!(self, Self::CorruptFact(_)) || contains_corrupt_fact(self)
    }

    /// Returns `true` when the underlying SQLite error indicates a read-only violation
    /// (for example, an accidental write attempted on a `PRAGMA query_only = ON` reader).
    #[must_use]
    pub fn is_read_only_violation(&self) -> bool {
        matches!(
            self,
            Self::Rusqlite(rusqlite::Error::SqliteFailure(ffi, _))
                if ffi.code == ErrorCode::ReadOnly
        )
    }
}

/// Classifies a [`rusqlite::Error`] assuming [`CommitPhase::BeforeCommit`].
#[must_use]
pub fn classify_rusqlite_error(err: &rusqlite::Error) -> RetryClass {
    classify_rusqlite_error_in_phase(err, CommitPhase::BeforeCommit)
}

/// Classifies a [`rusqlite::Error`] with explicit [`CommitPhase`] awareness.
///
/// - `SQLITE_BUSY` / `SQLITE_LOCKED` before commit -> [`RetryClass::Transient`].
/// - `SQLITE_IOERR` / `SQLITE_PROTOCOL` during commit -> [`RetryClass::UnknownOutcome`]
///   (never blindly retry when commit persistence is uncertain).
/// - Corruption, constraint, schema, read-only, and type errors -> [`RetryClass::Permanent`].
#[must_use]
pub fn classify_rusqlite_error_in_phase(err: &rusqlite::Error, phase: CommitPhase) -> RetryClass {
    match err {
        rusqlite::Error::SqliteFailure(ffi, _) => match (phase, ffi.code) {
            (CommitPhase::BeforeCommit, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                RetryClass::Transient
            }
            (CommitPhase::DuringCommit, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => {
                RetryClass::UnknownOutcome
            }
            (
                CommitPhase::DuringCommit,
                ErrorCode::SystemIoFailure | ErrorCode::OperationInterrupted,
            ) => RetryClass::UnknownOutcome,
            _ => RetryClass::Permanent,
        },
        _ => RetryClass::Permanent,
    }
}

impl ClassifyRetry for SqliteError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Rusqlite(err) => classify_rusqlite_error(err),
            Self::CommitOutcomeUnknown(_) => RetryClass::UnknownOutcome,
            Self::CorruptFact(_)
            | Self::InvalidConfig(_)
            | Self::WalModeUnavailable { .. }
            | Self::BlockingTaskFailed(_) => RetryClass::Permanent,
        }
    }
}

impl From<SqliteError> for ApplicationError {
    fn from(err: SqliteError) -> Self {
        match err {
            SqliteError::CorruptFact(fact) => Self::corrupt_fact(fact),
            SqliteError::CommitOutcomeUnknown(raw) => {
                Self::internal_with_source(UnknownOutcomeError::with_source(
                    "sqlite commit outcome unknown",
                    SqliteError::CommitOutcomeUnknown(raw),
                ))
            }
            SqliteError::Rusqlite(raw) => match classify_rusqlite_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("SQLITE_BUSY", "Database temporarily busy")
                        .with_source(SqliteError::Rusqlite(raw))
                }
                RetryClass::UnknownOutcome => {
                    Self::internal_with_source(UnknownOutcomeError::with_source(
                        "sqlite commit outcome unknown",
                        SqliteError::Rusqlite(raw),
                    ))
                }
                RetryClass::Permanent => Self::internal_with_source(SqliteError::Rusqlite(raw)),
            },
            other => Self::internal_with_source(other),
        }
    }
}

/// Converts a rusqlite column decode failure into a normalized [`CorruptFact`].
pub(crate) fn corrupt_column(
    entity: &'static str,
    field: &'static str,
    err: rusqlite::Error,
) -> CorruptFact {
    CorruptFact::with_source(entity, field, "corrupt column value", err)
}

#[cfg(test)]
mod tests {
    use rusqlite::ffi;

    use super::*;

    fn sqlite_failure(code: i32) -> rusqlite::Error {
        rusqlite::Error::SqliteFailure(ffi::Error::new(code), None)
    }

    #[test]
    fn retry_classification_distinguishes_busy_io_during_commit_and_corrupt_fact() {
        let busy = sqlite_failure(ffi::SQLITE_BUSY);
        assert_eq!(classify_rusqlite_error(&busy), RetryClass::Transient);
        assert_eq!(
            classify_rusqlite_error_in_phase(&busy, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let locked = sqlite_failure(ffi::SQLITE_LOCKED);
        assert_eq!(classify_rusqlite_error(&locked), RetryClass::Transient);

        let ioerr = sqlite_failure(ffi::SQLITE_IOERR);
        assert_eq!(classify_rusqlite_error(&ioerr), RetryClass::Permanent);
        assert_eq!(
            classify_rusqlite_error_in_phase(&ioerr, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let readonly = sqlite_failure(ffi::SQLITE_READONLY);
        assert_eq!(classify_rusqlite_error(&readonly), RetryClass::Permanent);
        assert!(SqliteError::Rusqlite(readonly).is_read_only_violation());

        let corrupt: SqliteError = CorruptFact::new("tbl", "col", "bad").into();
        assert_eq!(corrupt.retry_class(), RetryClass::Permanent);
        assert!(corrupt.is_corrupt_fact());

        let app_corrupt: ApplicationError = corrupt.into();
        assert!(app_corrupt.is_corrupt_fact());
        assert_eq!(app_corrupt.status_code(), 500);
        assert_eq!(app_corrupt.retry_class(), RetryClass::Permanent);

        let app_busy: ApplicationError = SqliteError::Rusqlite(busy).into();
        assert_eq!(app_busy.status_code(), 503);
        assert_eq!(app_busy.retry_class(), RetryClass::Transient);

        let commit_unknown = SqliteError::from_commit_error(sqlite_failure(ffi::SQLITE_IOERR));
        assert_eq!(commit_unknown.retry_class(), RetryClass::UnknownOutcome);
        let app_unknown: ApplicationError = commit_unknown.into();
        assert_eq!(app_unknown.status_code(), 500);
        assert_eq!(app_unknown.retry_class(), RetryClass::UnknownOutcome);
    }
}

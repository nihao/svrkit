//! SQLite adapter error types, [`ApplicationError`] conversion, and orphan-rule-compliant
//! retry classification.

use std::error::Error;

use rusqlite::ErrorCode;
use svrkit_core::{
    ApplicationError, ClassifyRetry, CommitPhase, DataIntegrityError, RetryClass,
    UnknownOutcomeError, classify_error_chain_in_phase, contains_corrupt_fact,
};

/// Errors produced by the SQLite connection pool, migration runner, and transaction wrappers.
#[derive(Debug, thiserror::Error)]
pub enum SqliteError {
    #[error("sqlite driver error: {0}")]
    Rusqlite(#[from] rusqlite::Error),

    #[error("sqlite commit outcome unknown: {0}")]
    CommitOutcomeUnknown(#[source] rusqlite::Error),

    #[error("{0}")]
    DataIntegrityError(#[from] DataIntegrityError),

    #[error("invalid sqlite configuration: {0}")]
    InvalidConfig(String),

    #[error("invalid idempotency receipt code {code}: must be within 100..=599")]
    InvalidReceiptCode { code: u16 },

    #[error("failed to serialize idempotency receipt payload: {0}")]
    ReceiptSerialization(#[source] serde_json::Error),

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

    /// Returns `true` when this error represents or wraps a [`DataIntegrityError`].
    #[must_use]
    pub fn is_corrupt_fact(&self) -> bool {
        matches!(self, Self::DataIntegrityError(_)) || contains_corrupt_fact(self)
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
/// - Any [`DataIntegrityError`] in the error chain -> [`RetryClass::Permanent`].
/// - Any [`UnknownOutcomeError`] in the error chain -> [`RetryClass::UnknownOutcome`].
/// - `SQLITE_BUSY` / `SQLITE_LOCKED` before commit -> [`RetryClass::Transient`].
/// - `SQLITE_BUSY` / `SQLITE_LOCKED` / `SQLITE_IOERR` / `SQLITE_INTERRUPT` during commit ->
///   [`RetryClass::UnknownOutcome`] (never blindly retry when commit persistence is uncertain).
/// - Corruption, constraint, schema, read-only, and type errors -> [`RetryClass::Permanent`].
#[must_use]
pub fn classify_rusqlite_error_in_phase(err: &rusqlite::Error, phase: CommitPhase) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    if contains_unknown_outcome(err) {
        return RetryClass::UnknownOutcome;
    }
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

/// Classifies an arbitrary error chain containing SQLite / `rusqlite` / `svrkit-core` causes
/// assuming [`CommitPhase::BeforeCommit`].
#[must_use]
pub fn classify_sqlite_error_chain(err: &(dyn Error + 'static)) -> RetryClass {
    classify_sqlite_error_chain_in_phase(err, CommitPhase::BeforeCommit)
}

/// Classifies an arbitrary error chain containing SQLite / `rusqlite` / `svrkit-core` causes
/// with explicit [`CommitPhase`] awareness.
///
/// Priority:
/// 1. [`DataIntegrityError`] anywhere in `.source()` -> [`RetryClass::Permanent`].
/// 2. [`UnknownOutcomeError`] anywhere in `.source()` -> [`RetryClass::UnknownOutcome`].
/// 3. [`SqliteError`] / [`rusqlite::Error`] anywhere in `.source()` -> phase-aware SQLite
///    classification.
/// 4. Falls back to [`classify_error_chain_in_phase`] (`ApplicationError`, `std::io::Error`,
///    else fail-closed [`RetryClass::Permanent`]).
#[must_use]
pub fn classify_sqlite_error_chain_in_phase(
    err: &(dyn Error + 'static),
    phase: CommitPhase,
) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }

    let mut cur = Some(err);
    while let Some(cause) = cur {
        if cause.is::<UnknownOutcomeError>() {
            return RetryClass::UnknownOutcome;
        }
        if let Some(sqlite_err) = cause.downcast_ref::<SqliteError>() {
            return match sqlite_err {
                SqliteError::Rusqlite(raw) => classify_rusqlite_error_in_phase(raw, phase),
                SqliteError::CommitOutcomeUnknown(_) => RetryClass::UnknownOutcome,
                SqliteError::DataIntegrityError(_)
                | SqliteError::InvalidConfig(_)
                | SqliteError::InvalidReceiptCode { .. }
                | SqliteError::ReceiptSerialization(_)
                | SqliteError::WalModeUnavailable { .. }
                | SqliteError::BlockingTaskFailed(_) => RetryClass::Permanent,
            };
        }
        if let Some(raw) = cause.downcast_ref::<rusqlite::Error>() {
            return classify_rusqlite_error_in_phase(raw, phase);
        }
        cur = cause.source();
    }

    classify_error_chain_in_phase(err, phase)
}

fn contains_unknown_outcome(err: &(dyn Error + 'static)) -> bool {
    let mut cur = Some(err);
    while let Some(cause) = cur {
        if cause.is::<UnknownOutcomeError>() {
            return true;
        }
        cur = cause.source();
    }
    false
}

impl ClassifyRetry for SqliteError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Rusqlite(err) => classify_rusqlite_error(err),
            Self::CommitOutcomeUnknown(_) => RetryClass::UnknownOutcome,
            Self::DataIntegrityError(_)
            | Self::InvalidConfig(_)
            | Self::InvalidReceiptCode { .. }
            | Self::ReceiptSerialization(_)
            | Self::WalModeUnavailable { .. }
            | Self::BlockingTaskFailed(_) => RetryClass::Permanent,
        }
    }
}

impl From<SqliteError> for ApplicationError {
    fn from(err: SqliteError) -> Self {
        match err {
            SqliteError::DataIntegrityError(fact) => Self::corrupt_fact(fact),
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

/// Converts a rusqlite column decode failure into a normalized [`DataIntegrityError`].
pub(crate) fn corrupt_column(
    entity: &'static str,
    field: &'static str,
    err: rusqlite::Error,
) -> DataIntegrityError {
    DataIntegrityError::with_source(entity, field, "corrupt column value", err)
}

#[cfg(test)]
mod tests {
    use rusqlite::ffi;
    use svrkit_core::{ErrorExposure, ErrorKind};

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
        assert!(
            !classify_rusqlite_error_in_phase(&busy, CommitPhase::DuringCommit).may_retry_safely()
        );

        let locked = sqlite_failure(ffi::SQLITE_LOCKED);
        assert_eq!(classify_rusqlite_error(&locked), RetryClass::Transient);
        assert_eq!(
            classify_rusqlite_error_in_phase(&locked, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let ioerr = sqlite_failure(ffi::SQLITE_IOERR);
        assert_eq!(classify_rusqlite_error(&ioerr), RetryClass::Permanent);
        assert_eq!(
            classify_rusqlite_error_in_phase(&ioerr, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let interrupted = sqlite_failure(ffi::SQLITE_INTERRUPT);
        assert_eq!(classify_rusqlite_error(&interrupted), RetryClass::Permanent);
        assert_eq!(
            classify_rusqlite_error_in_phase(&interrupted, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let readonly = sqlite_failure(ffi::SQLITE_READONLY);
        assert_eq!(classify_rusqlite_error(&readonly), RetryClass::Permanent);
        assert!(SqliteError::Rusqlite(readonly).is_read_only_violation());

        let corrupt: SqliteError = DataIntegrityError::new("tbl", "col", "bad").into();
        assert_eq!(corrupt.retry_class(), RetryClass::Permanent);
        assert!(corrupt.is_corrupt_fact());

        let app_corrupt: ApplicationError = corrupt.into();
        assert!(app_corrupt.is_corrupt_fact());
        assert_eq!(app_corrupt.kind(), ErrorKind::Internal);
        assert!(app_corrupt.is_internal());
        assert_eq!(app_corrupt.exposure(), ErrorExposure::CorruptFact);
        assert_eq!(app_corrupt.retry_class(), RetryClass::Permanent);
        assert_eq!(
            classify_sqlite_error_chain_in_phase(&app_corrupt, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        let app_busy: ApplicationError = SqliteError::Rusqlite(busy).into();
        assert_eq!(app_busy.kind(), ErrorKind::Unavailable);
        assert!(app_busy.is_internal());
        assert_eq!(app_busy.exposure(), ErrorExposure::RedactedInternal);
        assert_eq!(app_busy.retry_class(), RetryClass::Transient);
        assert_eq!(
            classify_sqlite_error_chain(&app_busy),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_error_chain_in_phase(&app_busy, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        // Wrapped rusqlite::Error inside ApplicationError::internal_with_source walks the chain.
        let wrapped_locked =
            ApplicationError::internal_with_source(sqlite_failure(ffi::SQLITE_LOCKED));
        assert_eq!(
            classify_sqlite_error_chain(&wrapped_locked),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_error_chain_in_phase(&wrapped_locked, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        // DataIntegrityError embedded in a rusqlite conversion failure always stays Permanent.
        let corrupt_in_rusqlite = rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(DataIntegrityError::new("tbl", "col", "corrupt")),
        );
        assert_eq!(
            classify_rusqlite_error_in_phase(&corrupt_in_rusqlite, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        let commit_unknown = SqliteError::from_commit_error(sqlite_failure(ffi::SQLITE_IOERR));
        assert_eq!(commit_unknown.retry_class(), RetryClass::UnknownOutcome);
        assert!(!commit_unknown.retry_class().may_retry_safely());
        let app_unknown: ApplicationError = commit_unknown.into();
        assert_eq!(app_unknown.kind(), ErrorKind::Internal);
        assert!(app_unknown.is_internal());
        assert_eq!(app_unknown.retry_class(), RetryClass::UnknownOutcome);
        assert_eq!(
            classify_sqlite_error_chain(&app_unknown),
            RetryClass::UnknownOutcome
        );

        let commit_constraint =
            SqliteError::from_commit_error(sqlite_failure(ffi::SQLITE_CONSTRAINT));
        assert!(matches!(commit_constraint, SqliteError::Rusqlite(_)));
        assert_eq!(commit_constraint.retry_class(), RetryClass::Permanent);
    }
}

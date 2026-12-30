//! Unified fail-closed SQLite error taxonomy ([`SqliteError`]) and phase-aware
//! [`classify_sqlite_error`].

use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, IdempotencyPrincipalError,
    MigrationVerificationError, RetryClass, SafeDiagnosticError, UnknownOutcomeError,
    classify_error_chain_in_phase, classify_io_error_in_phase, contains_corrupt_fact,
};

use crate::shared::outbox::OutboxValidationError;
use crate::sqlite::code::{classify_sqlite_code_in_phase, is_retryable_sqlite_lock_code};
use crate::sqlite::uri::SqliteUriError;

/// Classifies a [`sqlx::Error`] from SQLite accounting for [`CommitPhase`].
///
/// - Any [`DataIntegrityError`] in the source chain short-circuits to [`RetryClass::Permanent`].
/// - `SQLITE_BUSY` (`5`), `SQLITE_LOCKED` (`6`), and `SQLITE_PROTOCOL` (`15`) map to
///   [`RetryClass::Transient`].
/// - I/O errors, `SQLITE_IOERR` (`10`), pool timeouts, or protocol failures during
///   [`CommitPhase::DuringCommit`] map to [`RetryClass::UnknownOutcome`] and MUST NEVER be
///   blindly retried.
#[must_use]
pub fn classify_sqlite_error(err: &sqlx::Error, phase: CommitPhase) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    match err {
        sqlx::Error::Database(db_err) => db_err.code().map_or(RetryClass::Permanent, |code| {
            classify_sqlite_code_in_phase(code.as_ref(), phase)
        }),
        sqlx::Error::Io(io_err) => classify_io_error_in_phase(io_err, phase),
        sqlx::Error::PoolTimedOut => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::Protocol(_) | sqlx::Error::WorkerCrashed => match phase {
            CommitPhase::BeforeCommit => RetryClass::Permanent,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        other => classify_error_chain_in_phase(other, phase),
    }
}

/// Unified errors produced by SQLite pool, migrations, transactions, idempotency, and outbox
/// operations.
#[derive(Debug, thiserror::Error)]
pub enum SqliteError {
    #[error("invalid SQLite configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid SQLite URI: {0}")]
    InvalidUri(#[from] SqliteUriError),
    #[error("invalid idempotency scope: {0}")]
    InvalidIdempotencyScope(#[from] IdempotencyPrincipalError),
    #[error("invalid outbox input: {0}")]
    OutboxValidation(#[from] OutboxValidationError),
    #[error("SQLite WAL journal mode unavailable (got `{actual}`)")]
    WalModeUnavailable { actual: String },
    #[error("schema migration verification failed: {0}")]
    MigrationVerification(#[from] MigrationVerificationError),
    #[error("persisted data integrity violation: {0}")]
    DataIntegrity(#[from] DataIntegrityError),
    #[error("failed to serialize or deserialize JSON payload: {0}")]
    Serialization(#[source] serde_json::Error),
    #[error("commit outcome unknown (do not blind-retry): {0}")]
    UnknownCommitOutcome(#[source] UnknownOutcomeError),
    #[error("SQLite database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl SqliteError {
    /// Converts a commit-phase [`sqlx::Error`] into [`SqliteError::UnknownCommitOutcome`]
    /// whenever commit durability is ambiguous (`RetryClass::UnknownOutcome`).
    #[must_use]
    pub fn from_commit_error(err: sqlx::Error) -> Self {
        if classify_sqlite_error(&err, CommitPhase::DuringCommit).is_unknown_outcome() {
            Self::UnknownCommitOutcome(UnknownOutcomeError::with_source(
                "SQLite commit terminated with ambiguous outcome",
                err,
            ))
        } else {
            Self::Database(err)
        }
    }

    /// Returns `true` when this error is a retryable SQLite lock contention error
    /// (`SQLITE_BUSY`, `SQLITE_LOCKED`, or `SQLITE_PROTOCOL`).
    #[must_use]
    pub fn is_retryable_lock_conflict(&self) -> bool {
        match self {
            Self::Database(sqlx::Error::Database(db_err)) => db_err
                .code()
                .is_some_and(|code| is_retryable_sqlite_lock_code(code.as_ref())),
            _ => false,
        }
    }

    /// Returns `true` when this error is a SQLite `UNIQUE` or `PRIMARY KEY` constraint violation
    /// (`SQLITE_CONSTRAINT_UNIQUE` `2067` or `SQLITE_CONSTRAINT_PRIMARYKEY` `1555`).
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        match self {
            Self::Database(sqlx::Error::Database(db_err)) => {
                db_err.is_unique_violation()
                    || db_err
                        .code()
                        .is_some_and(|c| matches!(c.as_ref(), "2067" | "1555"))
            }
            _ => false,
        }
    }

    /// Maps a SQLite unique constraint violation into a domain [`ApplicationError`] (for example
    /// `409 Conflict`), passing all other errors through `Into<ApplicationError>`.
    #[must_use]
    pub fn on_unique_violation<F>(self, map: F) -> ApplicationError
    where
        F: FnOnce() -> ApplicationError,
    {
        if self.is_unique_violation() {
            map()
        } else {
            self.into()
        }
    }
}

/// Checked column decoder converting a persisted SQLite `INTEGER` (`i64`) into `Dst` (`i16`,
/// `u16`, `u32`, `u64`, etc.), failing closed with [`SqliteError::DataIntegrity`]
/// (`500 DATA_INTEGRITY_VIOLATION`) if negative or out of range.
pub fn decode_checked_int<Dst>(
    table: &'static str,
    column: &'static str,
    value: i64,
) -> Result<Dst, SqliteError>
where
    Dst: TryFrom<i64>,
{
    Dst::try_from(value).map_err(|_| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            table,
            column,
            format!("persisted integer `{value}` out of range for target type"),
        ))
    })
}

impl SafeDiagnosticError for SqliteError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::DataIntegrity(_) => RetryClass::Permanent,
            Self::UnknownCommitOutcome(_) => RetryClass::UnknownOutcome,
            Self::Database(err) => classify_sqlite_error(err, phase),
            Self::InvalidConfig(_)
            | Self::InvalidUri(_)
            | Self::InvalidIdempotencyScope(_)
            | Self::OutboxValidation(_)
            | Self::WalModeUnavailable { .. }
            | Self::MigrationVerification(_)
            | Self::Serialization(_) => RetryClass::Permanent,
        }
    }
}

impl From<SqliteError> for ApplicationError {
    fn from(err: SqliteError) -> Self {
        match err {
            SqliteError::DataIntegrity(fact) => Self::corrupt_fact(fact),
            SqliteError::InvalidIdempotencyScope(err) => Self::from(err),
            SqliteError::OutboxValidation(err) => {
                Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
                    .with_detail(err.to_string())
            }
            other => Self::internal_with_diagnostic(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::fmt;
    use std::io;

    use sqlx::error::{DatabaseError, ErrorKind as SqlxErrorKind};

    use super::*;

    #[derive(Debug)]
    struct MockSqliteDbError {
        code: &'static str,
    }

    impl fmt::Display for MockSqliteDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "mock sqlite error {}", self.code)
        }
    }

    impl std::error::Error for MockSqliteDbError {}

    impl DatabaseError for MockSqliteDbError {
        fn message(&self) -> &str {
            "mock sqlite error"
        }

        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.code))
        }

        fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
            self
        }

        fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
            self
        }

        fn kind(&self) -> SqlxErrorKind {
            SqlxErrorKind::Other
        }
    }

    #[test]
    fn application_error_conversion_preserves_sqlite_retry_class_across_phases() {
        let busy: ApplicationError =
            SqliteError::Database(sqlx::Error::Database(Box::new(MockSqliteDbError {
                code: "5",
            })))
            .into();
        assert_eq!(
            busy.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            busy.retry_class(CommitPhase::DuringCommit),
            RetryClass::Transient
        );

        let locked: ApplicationError =
            SqliteError::Database(sqlx::Error::Database(Box::new(MockSqliteDbError {
                code: "6",
            })))
            .into();
        assert_eq!(
            locked.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );

        let ioerr: ApplicationError =
            SqliteError::Database(sqlx::Error::Database(Box::new(MockSqliteDbError {
                code: "10",
            })))
            .into();
        assert_eq!(
            ioerr.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            ioerr.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let corrupt: ApplicationError =
            SqliteError::DataIntegrity(DataIntegrityError::new("tasks", "priority", "negative"))
                .into();
        assert_eq!(
            corrupt.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert!(corrupt.is_corrupt_fact());
    }

    #[test]
    fn classify_sqlite_error_escalates_commit_io_to_unknown_outcome() {
        let io_err = sqlx::Error::Io(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "disk I/O interrupted during COMMIT",
        ));
        assert_eq!(
            classify_sqlite_error(&io_err, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_error(&io_err, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let wrapped = SqliteError::from_commit_error(io_err);
        assert!(matches!(wrapped, SqliteError::UnknownCommitOutcome(_)));
        assert_eq!(
            wrapped.retry_class(CommitPhase::BeforeCommit),
            RetryClass::UnknownOutcome
        );
        assert!(
            !wrapped
                .retry_class(CommitPhase::DuringCommit)
                .may_retry_safely()
        );
    }

    #[test]
    fn worker_crashed_escalates_during_commit_and_principal_error_preserves_bad_request() {
        let crashed = sqlx::Error::WorkerCrashed;
        assert_eq!(
            classify_sqlite_error(&crashed, CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlite_error(&crashed, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        let commit_crashed = SqliteError::from_commit_error(crashed);
        assert!(matches!(
            commit_crashed,
            SqliteError::UnknownCommitOutcome(_)
        ));
        assert_eq!(
            commit_crashed.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let scope_sqlite = SqliteError::from(IdempotencyPrincipalError::InvalidSystemScope);
        let scope_app = ApplicationError::from(scope_sqlite);
        assert_eq!(scope_app.kind(), svrkit_core::ErrorKind::BadRequest);
        assert_eq!(scope_app.code(), "INVALID_IDEMPOTENCY_SCOPE");
        assert!(!scope_app.is_internal());
    }
}

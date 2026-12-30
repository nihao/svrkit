//! Unified fail-closed PostgreSQL error taxonomy ([`PgError`]) and phase-aware
//! [`classify_pg_error`].

use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, IdempotencyPrincipalError,
    MigrationVerificationError, RetryClass, SafeDiagnosticError, UnknownOutcomeError,
    classify_error_chain_in_phase, classify_io_error_in_phase, contains_corrupt_fact,
};

use crate::pg::audit::AUDIT_LOG_ENTRIES_TABLE;
use crate::pg::audit_chain::AuditChainTamperError;
use crate::pg::schema::PgIdentifierError;
use crate::pg::sqlstate::{PgSqlState, classify_sqlstate_in_phase};
use crate::shared::outbox::OutboxValidationError;

/// Classifies a [`sqlx::Error`] accounting for [`CommitPhase`].
///
/// - Any [`DataIntegrityError`] in the source chain short-circuits to [`RetryClass::Permanent`].
/// - `40001` (`serialization_failure`) and `40P01` (`deadlock_detected`) map to
///   [`RetryClass::Transient`] before commit.
/// - Disconnections, I/O errors, protocol drops, and shutdown SQLSTATEs during
///   [`CommitPhase::DuringCommit`] map to [`RetryClass::UnknownOutcome`] and MUST NEVER be
///   blindly retried.
#[must_use]
pub fn classify_pg_error(err: &sqlx::Error, phase: CommitPhase) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    match err {
        sqlx::Error::Database(db_err) => db_err.code().map_or(RetryClass::Permanent, |code| {
            classify_sqlstate_in_phase(code.as_ref(), phase)
        }),
        sqlx::Error::Io(io_err) => classify_io_error_in_phase(io_err, phase),
        sqlx::Error::PoolTimedOut => match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        sqlx::Error::Protocol(_) | sqlx::Error::Tls(_) => match phase {
            CommitPhase::BeforeCommit => RetryClass::Permanent,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        },
        other => classify_error_chain_in_phase(other, phase),
    }
}

/// Extracts the [`PgSqlState`] from a [`sqlx::Error::Database`], if present.
#[must_use]
pub fn extract_sqlstate(err: &sqlx::Error) -> Option<PgSqlState> {
    match err {
        sqlx::Error::Database(db_err) => db_err.code().map(|c| PgSqlState::from_code(c.as_ref())),
        _ => None,
    }
}

/// Unified errors produced by PostgreSQL pool, migrations, transactions, idempotency, audit
/// ledger, and transactional outbox operations.
#[derive(Debug, thiserror::Error)]
pub enum PgError {
    #[error("invalid PostgreSQL configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid PostgreSQL identifier: {0}")]
    InvalidIdentifier(#[from] PgIdentifierError),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("invalid idempotency scope: {0}")]
    InvalidIdempotencyScope(#[from] IdempotencyPrincipalError),
    #[error("invalid outbox input: {0}")]
    OutboxValidation(#[from] OutboxValidationError),
    #[error("invalid PostgreSQL outbox job UUID `{raw}`: {source}")]
    InvalidOutboxJobId {
        raw: String,
        #[source]
        source: uuid::Error,
    },
    #[error("audit chain verification failed: {0}")]
    AuditTampered(#[from] AuditChainTamperError),
    #[error("PostgreSQL search_path is not pinned to expected hardened posture")]
    SearchPathNotPinned,
    #[error("PostgreSQL runtime role violated least-privilege invariants: {violations:?}")]
    UnsafeRuntimeRole { violations: Vec<&'static str> },
    #[error("schema migration verification failed: {0}")]
    MigrationVerification(#[from] MigrationVerificationError),
    #[error("persisted data integrity violation: {0}")]
    DataIntegrity(#[from] DataIntegrityError),
    #[error("concurrent idempotency key conflict exhausted retry budget")]
    IdempotencyConflict,
    #[error("failed to serialize or deserialize JSON payload: {0}")]
    Serialization(#[source] serde_json::Error),
    #[error("commit outcome unknown (do not blind-retry): {0}")]
    UnknownCommitOutcome(#[source] UnknownOutcomeError),
    #[error("PostgreSQL database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl PgError {
    /// Converts a commit-phase [`sqlx::Error`] into [`PgError::UnknownCommitOutcome`] whenever
    /// commit durability is ambiguous (`RetryClass::UnknownOutcome`).
    #[must_use]
    pub fn from_commit_error(err: sqlx::Error) -> Self {
        if classify_pg_error(&err, CommitPhase::DuringCommit).is_unknown_outcome() {
            Self::UnknownCommitOutcome(UnknownOutcomeError::with_source(
                "PostgreSQL commit terminated with ambiguous outcome",
                err,
            ))
        } else {
            Self::Database(err)
        }
    }

    /// Returns `true` when this error is a PostgreSQL `40001` serialization failure or `40P01`
    /// deadlock error.
    #[must_use]
    pub fn is_retryable_tx_conflict(&self) -> bool {
        match self {
            Self::Database(err) => {
                extract_sqlstate(err).is_some_and(PgSqlState::is_tx_retryable_conflict)
            }
            _ => false,
        }
    }

    /// Returns `true` when this error is a PostgreSQL `23505` unique constraint violation.
    #[must_use]
    pub fn is_unique_violation(&self) -> bool {
        match self {
            Self::Database(err) => extract_sqlstate(err) == Some(PgSqlState::UniqueViolation),
            _ => false,
        }
    }

    /// Maps a PostgreSQL `23505` unique constraint violation into a domain [`ApplicationError`]
    /// (for example `409 Conflict`), passing all other errors through `Into<ApplicationError>`.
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

/// Checked column decoder converting a persisted signed integer into `T`, failing closed with
/// [`PgError::DataIntegrity`] (`500 DATA_INTEGRITY_VIOLATION`) if negative or out of range.
pub fn decode_checked_int<Src, Dst>(
    table: &'static str,
    column: &'static str,
    value: Src,
) -> Result<Dst, PgError>
where
    Src: Copy + std::fmt::Display,
    Dst: TryFrom<Src>,
{
    Dst::try_from(value).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            table,
            column,
            format!("persisted integer `{value}` out of range for target type"),
        ))
    })
}

impl SafeDiagnosticError for PgError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::DataIntegrity(_) => RetryClass::Permanent,
            Self::IdempotencyConflict => match phase {
                CommitPhase::BeforeCommit => RetryClass::Transient,
                CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
            },
            Self::UnknownCommitOutcome(_) => RetryClass::UnknownOutcome,
            Self::Database(err) => classify_pg_error(err, phase),
            Self::InvalidConfig(_)
            | Self::InvalidIdentifier(_)
            | Self::InvalidInput(_)
            | Self::InvalidIdempotencyScope(_)
            | Self::OutboxValidation(_)
            | Self::InvalidOutboxJobId { .. }
            | Self::AuditTampered(_)
            | Self::SearchPathNotPinned
            | Self::UnsafeRuntimeRole { .. }
            | Self::MigrationVerification(_)
            | Self::Serialization(_) => RetryClass::Permanent,
        }
    }
}

impl From<PgError> for ApplicationError {
    fn from(err: PgError) -> Self {
        match err {
            PgError::DataIntegrity(fact) => Self::corrupt_fact(fact),
            PgError::AuditTampered(err) => Self::corrupt_fact(DataIntegrityError::new(
                AUDIT_LOG_ENTRIES_TABLE,
                "entry_hash",
                err.to_string(),
            )),
            PgError::InvalidInput(detail) => {
                Self::bad_request("INVALID_DB_INPUT", "Invalid database input").with_detail(detail)
            }
            PgError::InvalidIdempotencyScope(err) => Self::from(err),
            PgError::IdempotencyConflict => Self::conflict(
                "IDEMPOTENCY_CONFLICT",
                "Concurrent idempotency conflict; please retry",
            )
            .with_diagnostic_source(PgError::IdempotencyConflict),
            PgError::OutboxValidation(err) => {
                Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
                    .with_detail(err.to_string())
            }
            PgError::InvalidOutboxJobId { raw, .. } => {
                Self::bad_request("INVALID_OUTBOX_JOB_ID", "Invalid outbox job UUID")
                    .with_detail(format!("job_id `{raw}` is not a valid UUID"))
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
    struct MockPgDbError {
        code: &'static str,
    }

    impl fmt::Display for MockPgDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "mock pg error {}", self.code)
        }
    }

    impl std::error::Error for MockPgDbError {}

    impl DatabaseError for MockPgDbError {
        fn message(&self) -> &str {
            "mock pg error"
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
    fn application_error_conversion_preserves_pg_retry_class_across_phases() {
        let serialization: ApplicationError =
            PgError::Database(sqlx::Error::Database(Box::new(MockPgDbError {
                code: "40001",
            })))
            .into();
        assert_eq!(
            serialization.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            serialization.retry_class(CommitPhase::DuringCommit),
            RetryClass::Transient
        );

        let deadlock: ApplicationError =
            PgError::Database(sqlx::Error::Database(Box::new(MockPgDbError {
                code: "40P01",
            })))
            .into();
        assert_eq!(
            deadlock.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );

        let shutdown: ApplicationError =
            PgError::Database(sqlx::Error::Database(Box::new(MockPgDbError {
                code: "57P01",
            })))
            .into();
        assert_eq!(
            shutdown.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            shutdown.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let unique: ApplicationError =
            PgError::Database(sqlx::Error::Database(Box::new(MockPgDbError {
                code: "23505",
            })))
            .into();
        assert_eq!(
            unique.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );

        let corrupt: ApplicationError =
            PgError::DataIntegrity(DataIntegrityError::new("orders", "amount", "negative")).into();
        assert_eq!(
            corrupt.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert!(corrupt.is_corrupt_fact());
    }

    #[test]
    fn classify_pg_error_escalates_commit_io_to_unknown_outcome() {
        let io_err = sqlx::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "connection reset during COMMIT",
        ));
        assert_eq!(
            classify_pg_error(&io_err, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_pg_error(&io_err, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        let wrapped = PgError::from_commit_error(io_err);
        assert!(matches!(wrapped, PgError::UnknownCommitOutcome(_)));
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
    fn query_canceled_57014_escalates_during_commit_and_principal_error_preserves_bad_request() {
        let canceled = sqlx::Error::Database(Box::new(MockPgDbError { code: "57014" }));
        assert_eq!(
            classify_pg_error(&canceled, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_pg_error(&canceled, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        let commit_canceled = PgError::from_commit_error(canceled);
        assert!(matches!(commit_canceled, PgError::UnknownCommitOutcome(_)));

        let scope_pg = PgError::from(IdempotencyPrincipalError::InvalidSystemScope);
        let scope_app = ApplicationError::from(scope_pg);
        assert_eq!(scope_app.kind(), svrkit_core::ErrorKind::BadRequest);
        assert_eq!(scope_app.code(), "INVALID_IDEMPOTENCY_SCOPE");
        assert!(!scope_app.is_internal());

        let conflict_pg = PgError::IdempotencyConflict;
        assert_eq!(
            conflict_pg.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            conflict_pg.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        let conflict_app = ApplicationError::from(conflict_pg);
        assert_eq!(conflict_app.kind(), svrkit_core::ErrorKind::Conflict);
        assert_eq!(conflict_app.code(), "IDEMPOTENCY_CONFLICT");
        assert!(!conflict_app.is_internal());
        assert_eq!(
            conflict_app.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            conflict_app.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
    }
}

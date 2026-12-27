//! Fail-closed PostgreSQL error taxonomy ([`PgError`]) and phase-aware [`classify_pg_error`].

use svrkit_core::{
    ApplicationError, CommitPhase, DataIntegrityError, MigrationVerificationError, RetryClass,
    SafeDiagnosticError, UnknownOutcomeError, classify_error_chain_in_phase,
    classify_io_error_in_phase, contains_corrupt_fact,
};

use crate::schema::PgIdentifierError;
use crate::sqlstate::{PgSqlState, classify_sqlstate_in_phase};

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

/// Errors produced by `svrkit-pg` pool construction, migrations, transactions, and idempotency.
#[derive(Debug, thiserror::Error)]
pub enum PgError {
    #[error("invalid PostgreSQL configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid PostgreSQL identifier: {0}")]
    InvalidIdentifier(#[from] PgIdentifierError),
    #[error("PostgreSQL search_path is not pinned to expected hardened posture")]
    SearchPathNotPinned,
    #[error("PostgreSQL runtime role violated least-privilege invariants: {violations:?}")]
    UnsafeRuntimeRole { violations: Vec<&'static str> },
    #[error("schema migration verification failed: {0}")]
    MigrationVerification(#[from] MigrationVerificationError),
    #[error("persisted data integrity violation: {0}")]
    DataIntegrity(#[from] DataIntegrityError),
    #[error("failed to serialize or deserialize idempotency receipt payload: {0}")]
    ReceiptSerialization(#[source] serde_json::Error),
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
        match self {
            Self::DataIntegrity(_) => RetryClass::Permanent,
            Self::UnknownCommitOutcome(_) => RetryClass::UnknownOutcome,
            Self::Database(err) => classify_pg_error(err, phase),
            Self::InvalidConfig(_)
            | Self::InvalidIdentifier(_)
            | Self::SearchPathNotPinned
            | Self::UnsafeRuntimeRole { .. }
            | Self::MigrationVerification(_)
            | Self::ReceiptSerialization(_) => RetryClass::Permanent,
        }
    }
}

impl From<PgError> for ApplicationError {
    fn from(err: PgError) -> Self {
        match err {
            PgError::DataIntegrity(fact) => Self::corrupt_fact(fact),
            other => Self::internal_with_source(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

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
}

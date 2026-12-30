//! Pure, fail-closed PostgreSQL SQLSTATE taxonomy and phase-aware retry classification.

use svrkit_core::{CommitPhase, RetryClass};

/// Canonical PostgreSQL 5-character SQLSTATE codes used by retry and conflict logic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PgSqlState {
    /// `40001` — `serialization_failure`
    SerializationFailure,
    /// `40P01` — `deadlock_detected`
    DeadlockDetected,
    /// `55P03` — `lock_not_available`
    LockNotAvailable,
    /// `53300` — `too_many_connections`
    TooManyConnections,
    /// `23505` — `unique_violation`
    UniqueViolation,
    /// `23503` — `foreign_key_violation`
    ForeignKeyViolation,
    /// `23514` — `check_violation`
    CheckViolation,
    /// `23502` — `not_null_violation`
    NotNullViolation,
    /// `08000` — `connection_exception`
    ConnectionException,
    /// `08001` — `sqlclient_unable_to_establish_sqlconnection`
    UnableToEstablishConnection,
    /// `08003` — `connection_does_not_exist`
    ConnectionDoesNotExist,
    /// `08004` — `sqlserver_rejected_establishment_of_sqlconnection`
    ConnectionRejected,
    /// `08006` — `connection_failure`
    ConnectionFailure,
    /// `08007` — `transaction_resolution_unknown`
    TransactionResolutionUnknown,
    /// `57014` — `query_canceled` (including `statement_timeout` cancellation)
    QueryCanceled,
    /// `57P01` — `admin_shutdown`
    AdminShutdown,
    /// `57P02` — `crash_shutdown`
    CrashShutdown,
    /// `57P03` — `cannot_connect_now`
    CannotConnectNow,
    /// Any other recognized or vendor-specific 5-character SQLSTATE code.
    Other,
}

impl PgSqlState {
    /// Parses a PostgreSQL 5-character SQLSTATE string into [`PgSqlState`].
    #[must_use]
    pub fn from_code(code: &str) -> Self {
        match code {
            "40001" => Self::SerializationFailure,
            "40P01" => Self::DeadlockDetected,
            "55P03" => Self::LockNotAvailable,
            "53300" => Self::TooManyConnections,
            "23505" => Self::UniqueViolation,
            "23503" => Self::ForeignKeyViolation,
            "23514" => Self::CheckViolation,
            "23502" => Self::NotNullViolation,
            "08000" => Self::ConnectionException,
            "08001" => Self::UnableToEstablishConnection,
            "08003" => Self::ConnectionDoesNotExist,
            "08004" => Self::ConnectionRejected,
            "08006" => Self::ConnectionFailure,
            "08007" => Self::TransactionResolutionUnknown,
            "57014" => Self::QueryCanceled,
            "57P01" => Self::AdminShutdown,
            "57P02" => Self::CrashShutdown,
            "57P03" => Self::CannotConnectNow,
            _ => Self::Other,
        }
    }

    /// Returns the retry classification for this SQLSTATE in the given [`CommitPhase`].
    #[must_use]
    pub const fn retry_class(self, phase: CommitPhase) -> RetryClass {
        match (phase, self) {
            (_, Self::TransactionResolutionUnknown) => RetryClass::UnknownOutcome,
            (
                CommitPhase::DuringCommit,
                Self::ConnectionException
                | Self::ConnectionDoesNotExist
                | Self::ConnectionFailure
                | Self::QueryCanceled
                | Self::AdminShutdown
                | Self::CrashShutdown,
            ) => RetryClass::UnknownOutcome,
            (
                _,
                Self::SerializationFailure
                | Self::DeadlockDetected
                | Self::LockNotAvailable
                | Self::TooManyConnections
                | Self::ConnectionException
                | Self::UnableToEstablishConnection
                | Self::ConnectionDoesNotExist
                | Self::ConnectionRejected
                | Self::ConnectionFailure
                | Self::QueryCanceled
                | Self::AdminShutdown
                | Self::CrashShutdown
                | Self::CannotConnectNow,
            ) => RetryClass::Transient,
            _ => RetryClass::Permanent,
        }
    }

    /// Returns `true` when this SQLSTATE represents a serialization conflict (`40001`), deadlock
    /// (`40P01`), or lock-not-available timeout (`55P03`) where PostgreSQL guarantees rollback and
    /// warrants transaction re-execution.
    #[must_use]
    pub const fn is_tx_retryable_conflict(self) -> bool {
        matches!(
            self,
            Self::SerializationFailure | Self::DeadlockDetected | Self::LockNotAvailable
        )
    }
}

/// Classifies a PostgreSQL 5-character SQLSTATE code accounting for [`CommitPhase`].
#[must_use]
pub fn classify_sqlstate_in_phase(sqlstate: &str, phase: CommitPhase) -> RetryClass {
    PgSqlState::from_code(sqlstate).retry_class(phase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlstate_classification_is_phase_aware_and_fail_closed() {
        assert_eq!(
            classify_sqlstate_in_phase("40001", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlstate_in_phase("40P01", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlstate_in_phase("55P03", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlstate_in_phase("55P03", CommitPhase::DuringCommit),
            RetryClass::Transient
        );
        assert!(PgSqlState::from_code("40001").is_tx_retryable_conflict());
        assert!(PgSqlState::from_code("40P01").is_tx_retryable_conflict());
        assert!(PgSqlState::from_code("55P03").is_tx_retryable_conflict());
        assert!(!PgSqlState::from_code("57014").is_tx_retryable_conflict());
        assert_eq!(
            classify_sqlstate_in_phase("57014", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlstate_in_phase("57014", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlstate_in_phase("23505", CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlstate_in_phase("08006", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlstate_in_phase("08006", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlstate_in_phase("08007", CommitPhase::BeforeCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlstate_in_phase("99999", CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
    }
}

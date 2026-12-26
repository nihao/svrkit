//! Pure, fail-closed PostgreSQL SQLSTATE and SQLite extended error-code retry classification.

use svrkit_core::{CommitPhase, RetryClass};

/// Classifies a PostgreSQL 5-character SQLSTATE code assuming [`CommitPhase::BeforeCommit`].
#[must_use]
pub fn classify_sqlstate(sqlstate: &str) -> RetryClass {
    classify_sqlstate_in_phase(sqlstate, CommitPhase::BeforeCommit)
}

/// Classifies a PostgreSQL 5-character SQLSTATE code accounting for [`CommitPhase`].
///
/// During [`CommitPhase::DuringCommit`], connection drop and server crash/shutdown codes
/// (`08000`, `08003`, `08006`, `08007`, `57P01`, `57P02`) map to [`RetryClass::UnknownOutcome`].
#[must_use]
pub fn classify_sqlstate_in_phase(sqlstate: &str, phase: CommitPhase) -> RetryClass {
    match (phase, sqlstate) {
        (_, "08007") => RetryClass::UnknownOutcome,
        (CommitPhase::DuringCommit, "08000" | "08003" | "08006" | "57P01" | "57P02") => {
            RetryClass::UnknownOutcome
        }
        (
            _,
            "40001" // serialization_failure
            | "40P01" // deadlock_detected
            | "55P03" // lock_not_available
            | "53300" // too_many_connections
            | "08000" // connection_exception
            | "08001" // sqlclient_unable_to_establish_sqlconnection
            | "08003" // connection_does_not_exist
            | "08004" // sqlserver_rejected_establishment_of_sqlconnection
            | "08006" // connection_failure
            | "57P01" // admin_shutdown
            | "57P02" // crash_shutdown
            | "57P03", // cannot_connect_now
        ) => RetryClass::Transient,
        _ => RetryClass::Permanent,
    }
}

/// Classifies a SQLite numeric error code string (primary or extended) accounting for
/// [`CommitPhase`].
#[must_use]
pub fn classify_sqlite_code_in_phase(code: &str, phase: CommitPhase) -> RetryClass {
    let Ok(raw) = code.parse::<u32>() else {
        return RetryClass::Permanent;
    };
    let primary = raw & 0xff;
    match (phase, primary) {
        // SQLITE_BUSY (5), SQLITE_LOCKED (6), SQLITE_PROTOCOL (15)
        (_, 5 | 6 | 15) => RetryClass::Transient,
        // SQLITE_IOERR (10) during commit leaves durability ambiguous -> UnknownOutcome.
        (CommitPhase::DuringCommit, 10) => RetryClass::UnknownOutcome,
        _ => RetryClass::Permanent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_and_sqlite_code_classification_is_phase_aware() {
        assert_eq!(classify_sqlstate("40001"), RetryClass::Transient);
        assert_eq!(classify_sqlstate("23505"), RetryClass::Permanent);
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
            classify_sqlite_code_in_phase("5", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("261", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("10", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlite_code_in_phase("2067", CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
    }
}

//! Pure, fail-closed PostgreSQL 5-character SQLSTATE retry classification.

use svrkit_core::{CommitPhase, RetryClass};

/// Classifies a PostgreSQL 5-character SQLSTATE code assuming [`CommitPhase::BeforeCommit`].
///
/// - `"08007"` (`transaction_resolution_unknown`) -> [`RetryClass::UnknownOutcome`].
/// - Serialization/deadlock/lock/connection/shutdown transient codes -> [`RetryClass::Transient`].
/// - Integrity/syntax/privilege/unknown codes -> [`RetryClass::Permanent`].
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_sqlstate_table_driven_classification() {
        let cases = [
            // (sqlstate, before_commit, during_commit)
            (
                "08007",
                RetryClass::UnknownOutcome,
                RetryClass::UnknownOutcome,
            ),
            ("08000", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("08003", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("08006", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("57P01", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("57P02", RetryClass::Transient, RetryClass::UnknownOutcome),
            ("40001", RetryClass::Transient, RetryClass::Transient),
            ("40P01", RetryClass::Transient, RetryClass::Transient),
            ("55P03", RetryClass::Transient, RetryClass::Transient),
            ("53300", RetryClass::Transient, RetryClass::Transient),
            ("08001", RetryClass::Transient, RetryClass::Transient),
            ("08004", RetryClass::Transient, RetryClass::Transient),
            ("57P03", RetryClass::Transient, RetryClass::Transient),
            ("57014", RetryClass::Permanent, RetryClass::Permanent),
            ("23505", RetryClass::Permanent, RetryClass::Permanent),
            ("23503", RetryClass::Permanent, RetryClass::Permanent),
            ("23502", RetryClass::Permanent, RetryClass::Permanent),
            ("22P02", RetryClass::Permanent, RetryClass::Permanent),
            ("42601", RetryClass::Permanent, RetryClass::Permanent),
            ("42501", RetryClass::Permanent, RetryClass::Permanent),
            ("99999", RetryClass::Permanent, RetryClass::Permanent),
            ("", RetryClass::Permanent, RetryClass::Permanent),
        ];

        for (code, before, during) in cases {
            assert_eq!(classify_sqlstate(code), before, "before commit {code}");
            assert_eq!(
                classify_sqlstate_in_phase(code, CommitPhase::DuringCommit),
                during,
                "during commit {code}"
            );
        }
    }
}

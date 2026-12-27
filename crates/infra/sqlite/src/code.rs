//! Pure, fail-closed SQLite primary & extended result-code retry classification.

use svrkit_core::{CommitPhase, RetryClass};

/// Primary SQLite result code `SQLITE_BUSY` (`5`).
pub const SQLITE_BUSY: u32 = 5;
/// Primary SQLite result code `SQLITE_LOCKED` (`6`).
pub const SQLITE_LOCKED: u32 = 6;
/// Primary SQLite result code `SQLITE_IOERR` (`10`).
pub const SQLITE_IOERR: u32 = 10;
/// Primary SQLite result code `SQLITE_PROTOCOL` (`15`).
pub const SQLITE_PROTOCOL: u32 = 15;
/// Primary SQLite result code `SQLITE_CONSTRAINT` (`19`).
pub const SQLITE_CONSTRAINT: u32 = 19;

/// Extracts the primary (lowest 8 bits) SQLite numeric error code from a primary or extended
/// code string (e.g. `"5"` -> `Some(5)`, `"261"` -> `Some(5)`, `"262"` -> `Some(6)`).
#[must_use]
pub fn parse_primary_sqlite_code(code: &str) -> Option<u32> {
    let raw = code.parse::<u32>().ok()?;
    Some(raw & 0xff)
}

/// Returns `true` when `code` represents a retryable SQLite lock contention code
/// (`SQLITE_BUSY`, `SQLITE_LOCKED`, or `SQLITE_PROTOCOL`, including extended codes).
#[must_use]
pub fn is_retryable_sqlite_lock_code(code: &str) -> bool {
    matches!(
        parse_primary_sqlite_code(code),
        Some(SQLITE_BUSY | SQLITE_LOCKED | SQLITE_PROTOCOL)
    )
}

/// Classifies a SQLite numeric error code string (primary or extended) accounting for
/// [`CommitPhase`].
///
/// - `SQLITE_BUSY` (`5`), `SQLITE_LOCKED` (`6`), and `SQLITE_PROTOCOL` (`15`) map to
///   [`RetryClass::Transient`].
/// - `SQLITE_IOERR` (`10`) during [`CommitPhase::DuringCommit`] leaves transaction durability
///   ambiguous and maps to [`RetryClass::UnknownOutcome`].
/// - All other codes (including constraint violations) fail closed as [`RetryClass::Permanent`].
#[must_use]
pub fn classify_sqlite_code_in_phase(code: &str, phase: CommitPhase) -> RetryClass {
    let Some(primary) = parse_primary_sqlite_code(code) else {
        return RetryClass::Permanent;
    };
    match (phase, primary) {
        (_, SQLITE_BUSY | SQLITE_LOCKED | SQLITE_PROTOCOL) => RetryClass::Transient,
        (CommitPhase::DuringCommit, SQLITE_IOERR) => RetryClass::UnknownOutcome,
        _ => RetryClass::Permanent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_primary_and_extended_codes_classify_phase_safely() {
        assert_eq!(
            classify_sqlite_code_in_phase("5", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("261", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("6", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("262", CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_sqlite_code_in_phase("10", CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlite_code_in_phase("10", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlite_code_in_phase("266", CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_sqlite_code_in_phase("2067", CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_sqlite_code_in_phase("not-a-number", CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
        assert!(is_retryable_sqlite_lock_code("5"));
        assert!(is_retryable_sqlite_lock_code("262"));
        assert!(!is_retryable_sqlite_lock_code("19"));
    }
}

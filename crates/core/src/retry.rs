//! Pure, fail-closed retry classification for standard errors, error chains, HTTP status codes,
//! and PostgreSQL SQLSTATE codes.
//!
//! Core invariants:
//! - Any [`CorruptFact`] anywhere in an error's `.source()` chain immediately short-circuits to
//!   [`RetryClass::Permanent`].
//! - Uncertain commit/submission failures map to [`RetryClass::UnknownOutcome`] and must NEVER
//!   be blindly retried without idempotency receipt verification or reconciliation.

use std::error::Error;
use std::io;

use crate::error::{ApplicationError, CorruptFact, ErrorKind, find_corrupt_fact_in_chain};

/// Retryability classification of a failed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryClass {
    /// Explicitly transient failure safe to retry for read-only or idempotent operations.
    Transient,
    /// Permanent failure (validation/logic/invariant error or [`CorruptFact`]). Do not retry.
    Permanent,
    /// Commit or mutation outcome is uncertain (e.g., disconnect or timeout during `COMMIT`).
    /// Must NOT be blindly retried; recover via idempotency receipt or state reconciliation.
    UnknownOutcome,
}

impl RetryClass {
    #[must_use]
    pub const fn is_transient(self) -> bool {
        matches!(self, Self::Transient)
    }

    #[must_use]
    pub const fn is_permanent(self) -> bool {
        matches!(self, Self::Permanent)
    }

    #[must_use]
    pub const fn is_unknown_outcome(self) -> bool {
        matches!(self, Self::UnknownOutcome)
    }

    /// Returns `true` only for [`RetryClass::Transient`]; both `Permanent` and `UnknownOutcome`
    /// return `false`.
    #[must_use]
    pub const fn may_retry_safely(self) -> bool {
        matches!(self, Self::Transient)
    }
}

/// Execution phase of a transactional or mutating submission, used to distinguish pre-commit
/// disconnects (`Transient`) from in-flight commit disconnects (`UnknownOutcome`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CommitPhase {
    /// Failure occurred before commit was transmitted (rollback is guaranteed).
    #[default]
    BeforeCommit,
    /// Failure occurred while transmitting or awaiting `COMMIT` (outcome is uncertain).
    DuringCommit,
}

/// Standard marker error indicating a commit or external mutation terminated with an uncertain
/// outcome (e.g. network drop/timeout while awaiting commit acknowledgement).
#[derive(Debug, thiserror::Error)]
#[error("commit outcome unknown: {message}")]
pub struct UnknownOutcomeError {
    pub message: String,
    #[source]
    pub source: Option<Box<dyn Error + Send + Sync + 'static>>,
}

impl UnknownOutcomeError {
    /// Creates an [`UnknownOutcomeError`] without an underlying cause.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    /// Creates an [`UnknownOutcomeError`] wrapping an underlying `Send + Sync` cause.
    #[must_use]
    pub fn with_source(
        message: impl Into<String>,
        source: impl Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }
}

/// Trait implemented by domain/core error types that classify their own retryability.
pub trait ClassifyRetry: Error + Send + Sync + 'static {
    fn retry_class(&self) -> RetryClass;
}

impl ClassifyRetry for CorruptFact {
    fn retry_class(&self) -> RetryClass {
        RetryClass::Permanent
    }
}

impl ClassifyRetry for UnknownOutcomeError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        RetryClass::UnknownOutcome
    }
}

impl ClassifyRetry for io::Error {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        classify_io_error(self)
    }
}

impl ClassifyRetry for ApplicationError {
    fn retry_class(&self) -> RetryClass {
        classify_application_error_in_phase(self, CommitPhase::BeforeCommit)
    }
}

/// Classifies an [`ApplicationError`] with explicit [`CommitPhase`] awareness.
///
/// - Any [`CorruptFact`] in `.source()` short-circuits to [`RetryClass::Permanent`].
/// - Any [`UnknownOutcomeError`] in `.source()` yields [`RetryClass::UnknownOutcome`].
/// - `408 Request Timeout`, `502 Bad Gateway`, and `504 Gateway Timeout` map to
///   [`RetryClass::UnknownOutcome`] during [`CommitPhase::DuringCommit`] and
///   [`RetryClass::Transient`] before commit.
/// - `500 Internal` delegates to its `.source()` chain under the same `phase`.
#[must_use]
pub fn classify_application_error_in_phase(
    err: &ApplicationError,
    phase: CommitPhase,
) -> RetryClass {
    if contains_corrupt_fact(err) {
        return RetryClass::Permanent;
    }
    if contains_unknown_outcome(err) {
        return RetryClass::UnknownOutcome;
    }
    if err.status_code() == 408 {
        return match phase {
            CommitPhase::BeforeCommit => RetryClass::Transient,
            CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
        };
    }
    match (phase, err.kind()) {
        (CommitPhase::DuringCommit, ErrorKind::BadGateway | ErrorKind::GatewayTimeout) => {
            RetryClass::UnknownOutcome
        }
        (
            _,
            ErrorKind::RateLimited
            | ErrorKind::BadGateway
            | ErrorKind::Unavailable
            | ErrorKind::GatewayTimeout,
        ) => RetryClass::Transient,
        (_, ErrorKind::Internal) => err.source().map_or(RetryClass::Permanent, |src| {
            classify_error_chain_in_phase(src, phase)
        }),
        (
            _,
            ErrorKind::BadRequest
            | ErrorKind::Unauthenticated
            | ErrorKind::Forbidden
            | ErrorKind::NotFound
            | ErrorKind::Conflict
            | ErrorKind::PreconditionFailed
            | ErrorKind::PayloadTooLarge
            | ErrorKind::Validation
            | ErrorKind::PreconditionRequired,
        ) => RetryClass::Permanent,
    }
}

impl ClassifyRetry for serde_json::Error {
    fn retry_class(&self) -> RetryClass {
        RetryClass::Permanent
    }
}

impl ClassifyRetry for std::fmt::Error {
    fn retry_class(&self) -> RetryClass {
        RetryClass::Permanent
    }
}

impl ClassifyRetry for std::str::Utf8Error {
    fn retry_class(&self) -> RetryClass {
        RetryClass::Permanent
    }
}

impl ClassifyRetry for std::string::FromUtf8Error {
    fn retry_class(&self) -> RetryClass {
        RetryClass::Permanent
    }
}

/// Returns `true` when `error` or any cause in its `.source()` chain is a [`CorruptFact`].
#[must_use]
pub fn contains_corrupt_fact(error: &(dyn Error + 'static)) -> bool {
    find_corrupt_fact_in_chain(error).is_some()
}

fn contains_unknown_outcome(error: &(dyn Error + 'static)) -> bool {
    let mut cur = Some(error);
    while let Some(cause) = cur {
        if cause.is::<UnknownOutcomeError>() {
            return true;
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>()
            && let Some(inner) = io_err.get_ref()
            && contains_unknown_outcome(inner)
        {
            return true;
        }
        cur = cause.source();
    }
    false
}

/// Classifies a `std::io::Error` assuming [`CommitPhase::BeforeCommit`].
#[must_use]
pub fn classify_io_error(error: &io::Error) -> RetryClass {
    classify_io_error_in_phase(error, CommitPhase::BeforeCommit)
}

/// Classifies a `std::io::Error` accounting for whether the error happened before or during commit.
#[must_use]
pub fn classify_io_error_in_phase(error: &io::Error, phase: CommitPhase) -> RetryClass {
    use io::ErrorKind as K;

    if contains_corrupt_fact(error) {
        return RetryClass::Permanent;
    }

    match (phase, error.kind()) {
        (
            CommitPhase::DuringCommit,
            K::TimedOut
            | K::ConnectionReset
            | K::ConnectionAborted
            | K::BrokenPipe
            | K::UnexpectedEof,
        ) => RetryClass::UnknownOutcome,
        (
            _,
            K::Interrupted
            | K::WouldBlock
            | K::TimedOut
            | K::ConnectionReset
            | K::ConnectionAborted
            | K::ConnectionRefused
            | K::BrokenPipe
            | K::UnexpectedEof,
        ) => RetryClass::Transient,
        _ => RetryClass::Permanent,
    }
}

/// Classifies any error chain assuming [`CommitPhase::BeforeCommit`].
///
/// Short-circuits immediately to [`RetryClass::Permanent`] if [`CorruptFact`] appears anywhere
/// in the `.source()` chain.
#[must_use]
pub fn classify_error_chain(error: &(dyn Error + 'static)) -> RetryClass {
    classify_error_chain_in_phase(error, CommitPhase::BeforeCommit)
}

/// Classifies any error chain with explicit [`CommitPhase`] awareness.
///
/// Priority order:
/// 1. Any [`CorruptFact`] anywhere in `.source()` -> [`RetryClass::Permanent`].
/// 2. Any [`UnknownOutcomeError`] anywhere in `.source()` -> [`RetryClass::UnknownOutcome`].
/// 3. Known standard/core errors (`ApplicationError`, `std::io::Error`).
/// 4. Unrecognized errors -> [`RetryClass::Permanent`] (fail-closed).
///
/// # Examples
///
/// ```
/// use std::io;
/// use svrkit_core::{
///     ApplicationError, CommitPhase, CorruptFact, RetryClass, classify_error_chain_in_phase,
/// };
///
/// let reset = ApplicationError::internal_with_source(io::Error::new(
///     io::ErrorKind::ConnectionReset,
///     "socket dropped",
/// ));
/// assert_eq!(
///     classify_error_chain_in_phase(&reset, CommitPhase::BeforeCommit),
///     RetryClass::Transient
/// );
/// assert_eq!(
///     classify_error_chain_in_phase(&reset, CommitPhase::DuringCommit),
///     RetryClass::UnknownOutcome
/// );
///
/// let corrupt = io::Error::new(
///     io::ErrorKind::ConnectionReset,
///     CorruptFact::new("ledger", "checksum", "mismatch"),
/// );
/// assert_eq!(
///     classify_error_chain_in_phase(&corrupt, CommitPhase::BeforeCommit),
///     RetryClass::Permanent
/// );
/// ```
#[must_use]
pub fn classify_error_chain_in_phase(
    error: &(dyn Error + 'static),
    phase: CommitPhase,
) -> RetryClass {
    if contains_corrupt_fact(error) {
        return RetryClass::Permanent;
    }
    if contains_unknown_outcome(error) {
        return RetryClass::UnknownOutcome;
    }

    let mut cur = Some(error);
    while let Some(cause) = cur {
        if let Some(app_err) = cause.downcast_ref::<ApplicationError>() {
            return classify_application_error_in_phase(app_err, phase);
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            let class = classify_io_error_in_phase(io_err, phase);
            if class != RetryClass::Permanent || io_err.kind() != io::ErrorKind::Other {
                return class;
            }
            if let Some(inner) = io_err.get_ref() {
                let inner_class = classify_error_chain_in_phase(inner, phase);
                if inner_class != RetryClass::Permanent {
                    return inner_class;
                }
            }
        }
        cur = cause.source();
    }

    RetryClass::Permanent
}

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

/// Returns `true` when an HTTP status code is conventionally transient (`408/429/500/502/503/504`).
#[must_use]
pub const fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Classifies an HTTP status code into [`RetryClass::Transient`] or [`RetryClass::Permanent`].
#[must_use]
pub const fn classify_http_status(status: u16) -> RetryClass {
    if is_transient_http_status(status) {
        RetryClass::Transient
    } else {
        RetryClass::Permanent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("wrapped: {0}")]
    struct Wrapper(#[source] Box<dyn Error + Send + Sync + 'static>);

    #[test]
    fn corrupt_fact_short_circuits_permanent_at_any_depth_in_source_chain() {
        // 1. Direct CorruptFact
        let direct = CorruptFact::new("orders", "status", "invalid enum");
        assert_eq!(direct.retry_class(), RetryClass::Permanent);
        assert_eq!(classify_error_chain(&direct), RetryClass::Permanent);

        // 2. CorruptFact wrapping a transient IO error (CorruptFact is outer)
        let corrupt_wrapping_io = CorruptFact::decode(
            "orders",
            "payload",
            io::Error::new(io::ErrorKind::BrokenPipe, "pipe broke"),
        );
        assert_eq!(
            classify_error_chain(&corrupt_wrapping_io),
            RetryClass::Permanent
        );

        // 3. Transient IO error wrapping a CorruptFact (CorruptFact is inner!)
        let io_wrapping_corrupt = io::Error::new(
            io::ErrorKind::BrokenPipe,
            CorruptFact::new("orders", "checksum", "mismatch"),
        );
        assert_eq!(io_wrapping_corrupt.retry_class(), RetryClass::Permanent);
        assert_eq!(
            classify_error_chain(&io_wrapping_corrupt),
            RetryClass::Permanent
        );

        // 4. Deeply nested inside UnknownOutcomeError + Wrapper + ApplicationError
        let deep = ApplicationError::unavailable("DOWN", "temp").with_source(
            UnknownOutcomeError::with_source(
                "commit lost",
                Wrapper(Box::new(CorruptFact::new("ledger", "rows", "corrupt"))),
            ),
        );
        assert_eq!(deep.retry_class(), RetryClass::Permanent);
        assert_eq!(
            classify_error_chain_in_phase(&deep, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
    }

    #[test]
    fn standard_errors_and_commit_phase_classify_transient_permanent_and_unknown_outcome() {
        // IO errors before vs during commit.
        let io_cases = [
            (
                io::ErrorKind::TimedOut,
                RetryClass::Transient,
                RetryClass::UnknownOutcome,
            ),
            (
                io::ErrorKind::ConnectionReset,
                RetryClass::Transient,
                RetryClass::UnknownOutcome,
            ),
            (
                io::ErrorKind::ConnectionAborted,
                RetryClass::Transient,
                RetryClass::UnknownOutcome,
            ),
            (
                io::ErrorKind::BrokenPipe,
                RetryClass::Transient,
                RetryClass::UnknownOutcome,
            ),
            (
                io::ErrorKind::UnexpectedEof,
                RetryClass::Transient,
                RetryClass::UnknownOutcome,
            ),
            (
                io::ErrorKind::ConnectionRefused,
                RetryClass::Transient,
                RetryClass::Transient,
            ),
            (
                io::ErrorKind::Interrupted,
                RetryClass::Transient,
                RetryClass::Transient,
            ),
            (
                io::ErrorKind::PermissionDenied,
                RetryClass::Permanent,
                RetryClass::Permanent,
            ),
            (
                io::ErrorKind::InvalidData,
                RetryClass::Permanent,
                RetryClass::Permanent,
            ),
        ];

        for (kind, before, during) in io_cases {
            let err = io::Error::new(kind, "test io");
            assert_eq!(classify_io_error(&err), before, "before commit {kind:?}");
            assert_eq!(
                classify_io_error_in_phase(&err, CommitPhase::DuringCommit),
                during,
                "during commit {kind:?}"
            );
        }

        // UnknownOutcomeError must never be retried blindly.
        let unknown = UnknownOutcomeError::new("socket closed after COMMIT sent");
        assert_eq!(unknown.retry_class(), RetryClass::UnknownOutcome);
        assert!(!unknown.retry_class().may_retry_safely());
        assert!(unknown.retry_class().is_unknown_outcome());

        let app_unknown = ApplicationError::internal_with_source(unknown);
        assert_eq!(app_unknown.retry_class(), RetryClass::UnknownOutcome);
        assert_eq!(
            classify_error_chain(&app_unknown),
            RetryClass::UnknownOutcome
        );

        // ApplicationError kinds.
        assert_eq!(
            ApplicationError::rate_limited("RATE", "slow down").retry_class(),
            RetryClass::Transient
        );
        assert_eq!(
            ApplicationError::service_not_ready("not ready").retry_class(),
            RetryClass::Transient
        );
        assert_eq!(
            ApplicationError::bad_request("BAD", "bad").retry_class(),
            RetryClass::Permanent
        );
        assert_eq!(
            ApplicationError::internal("BUG", "boom").retry_class(),
            RetryClass::Permanent
        );
        assert_eq!(
            ApplicationError::internal_with_source(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "reset"
            ))
            .retry_class(),
            RetryClass::Transient
        );

        // Internal(IO) and gateway/timeout ApplicationErrors promote to UnknownOutcome during commit.
        let app_reset = ApplicationError::internal_with_source(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset during commit",
        ));
        assert_eq!(
            classify_error_chain_in_phase(&app_reset, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_error_chain_in_phase(&app_reset, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        for err in [
            ApplicationError::gateway_timeout("GW_TIMEOUT", "timeout"),
            ApplicationError::bad_gateway("BAD_GW", "upstream dropped"),
            ApplicationError::request_timeout("REQ_TIMEOUT", "timed out"),
        ] {
            assert_eq!(
                classify_error_chain_in_phase(&err, CommitPhase::BeforeCommit),
                RetryClass::Transient
            );
            assert_eq!(
                classify_error_chain_in_phase(&err, CommitPhase::DuringCommit),
                RetryClass::UnknownOutcome
            );
        }

        // io::Error::other wrapping transient/unknown/corrupt causes walks inner source properly.
        let wrapped_reset = io::Error::other(io::Error::new(io::ErrorKind::BrokenPipe, "pipe"));
        assert_eq!(
            classify_error_chain_in_phase(&wrapped_reset, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_error_chain_in_phase(&wrapped_reset, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
        let wrapped_corrupt =
            io::Error::other(CorruptFact::new("items", "state", "unknown variant"));
        assert_eq!(
            classify_error_chain_in_phase(&wrapped_corrupt, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        // serde_json error is permanent.
        let json_err = serde_json::from_str::<serde_json::Value>("{bad").unwrap_err();
        assert_eq!(json_err.retry_class(), RetryClass::Permanent);
    }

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

        for status in [408, 429, 500, 502, 503, 504] {
            assert!(is_transient_http_status(status));
            assert_eq!(classify_http_status(status), RetryClass::Transient);
        }
        for status in [200, 400, 401, 403, 404, 409, 412, 422, 428] {
            assert!(!is_transient_http_status(status));
            assert_eq!(classify_http_status(status), RetryClass::Permanent);
        }
    }
}

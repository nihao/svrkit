//! Pure, fail-closed retry classification for standard errors, semantic [`ApplicationError`]
//! kinds, and error chains.
//!
//! Core invariants:
//! - Any [`DataIntegrityError`] anywhere in an error's `.source()` chain immediately short-circuits
//!   to [`RetryClass::Permanent`].
//! - Uncertain commit/submission failures map to [`RetryClass::UnknownOutcome`] and must NEVER
//!   be blindly retried without idempotency receipt verification or reconciliation.

use std::error::Error;
use std::io;

use crate::error::{ApplicationError, DataIntegrityError, ErrorKind, find_corrupt_fact_in_chain};

/// Retryability classification of a failed operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetryClass {
    /// Explicitly transient failure safe to retry for read-only or idempotent operations.
    Transient,
    /// Permanent failure (validation/logic/invariant error or [`DataIntegrityError`]). Do not retry.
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

/// Phase-aware diagnostic & retryability contract for structured error types.
pub trait SafeDiagnosticError: Error + Send + Sync + 'static {
    /// Classifies retryability accounting for whether failure occurred before or during commit.
    fn retry_class(&self, phase: CommitPhase) -> RetryClass;
}

impl SafeDiagnosticError for ApplicationError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        classify_application_error_in_phase(self, phase)
    }
}

impl SafeDiagnosticError for DataIntegrityError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        RetryClass::Permanent
    }
}

impl SafeDiagnosticError for UnknownOutcomeError {
    fn retry_class(&self, _phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        RetryClass::UnknownOutcome
    }
}

impl SafeDiagnosticError for io::Error {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        classify_io_error_in_phase(self, phase)
    }
}

/// Classifies an [`ApplicationError`] semantically with explicit [`CommitPhase`] awareness.
///
/// - Any [`DataIntegrityError`] in `.source()` short-circuits to [`RetryClass::Permanent`].
/// - Any [`UnknownOutcomeError`] in `.source()` yields [`RetryClass::UnknownOutcome`].
/// - [`ErrorKind::Timeout`], [`ErrorKind::BadGateway`], and [`ErrorKind::GatewayTimeout`] map to
///   [`RetryClass::UnknownOutcome`] during [`CommitPhase::DuringCommit`] and
///   [`RetryClass::Transient`] before commit.
/// - [`ErrorKind::Internal`] delegates to its `.source()` chain under the same `phase`.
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
    classify_application_error_checked(err, phase)
}

fn classify_application_error_checked(err: &ApplicationError, phase: CommitPhase) -> RetryClass {
    if let Some(class) = err.retry_snapshot(phase) {
        return class;
    }
    match (phase, err.kind()) {
        (
            CommitPhase::DuringCommit,
            ErrorKind::Timeout | ErrorKind::BadGateway | ErrorKind::GatewayTimeout,
        ) => RetryClass::UnknownOutcome,
        (
            _,
            ErrorKind::Timeout
            | ErrorKind::RateLimited
            | ErrorKind::BadGateway
            | ErrorKind::Unavailable
            | ErrorKind::GatewayTimeout,
        ) => RetryClass::Transient,
        (_, ErrorKind::Internal) => err.source().map_or(RetryClass::Permanent, |src| {
            classify_error_chain_checked(src, phase)
        }),
        (
            _,
            ErrorKind::BadRequest
            | ErrorKind::Unauthenticated
            | ErrorKind::Forbidden
            | ErrorKind::NotFound
            | ErrorKind::UnsupportedOperation
            | ErrorKind::Conflict
            | ErrorKind::PreconditionFailed
            | ErrorKind::PayloadTooLarge
            | ErrorKind::UnsupportedMediaType
            | ErrorKind::Validation
            | ErrorKind::PreconditionRequired,
        ) => RetryClass::Permanent,
    }
}

/// Returns `true` when `error` or any cause in its `.source()` chain is a [`DataIntegrityError`].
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
    if contains_corrupt_fact(error) {
        return RetryClass::Permanent;
    }
    classify_io_kind_in_phase(error.kind(), phase)
}

/// Classifies any error chain assuming [`CommitPhase::BeforeCommit`].
///
/// Short-circuits immediately to [`RetryClass::Permanent`] if [`DataIntegrityError`] appears
/// anywhere in the `.source()` chain.
#[must_use]
pub fn classify_error_chain(error: &(dyn Error + 'static)) -> RetryClass {
    classify_error_chain_in_phase(error, CommitPhase::BeforeCommit)
}

/// Classifies any error chain with explicit [`CommitPhase`] awareness.
///
/// Priority order:
/// 1. Any [`DataIntegrityError`] anywhere in `.source()` -> [`RetryClass::Permanent`].
/// 2. Any [`UnknownOutcomeError`] anywhere in `.source()` -> [`RetryClass::UnknownOutcome`].
/// 3. Known standard/core errors (`ApplicationError`, `std::io::Error`).
/// 4. Unrecognized errors -> [`RetryClass::Permanent`] (fail-closed).
///
/// # Examples
///
/// ```
/// use std::io;
/// use svrkit_core::{
///     ApplicationError, CommitPhase, DataIntegrityError, RetryClass, classify_error_chain_in_phase,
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
///     DataIntegrityError::new("ledger", "checksum", "mismatch"),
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
    classify_error_chain_checked(error, phase)
}

fn classify_error_chain_checked(error: &(dyn Error + 'static), phase: CommitPhase) -> RetryClass {
    let mut cur = Some(error);
    while let Some(cause) = cur {
        if let Some(app_err) = cause.downcast_ref::<ApplicationError>() {
            return <ApplicationError as SafeDiagnosticError>::retry_class(app_err, phase);
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            let class = classify_io_kind_in_phase(io_err.kind(), phase);
            if class != RetryClass::Permanent || io_err.kind() != io::ErrorKind::Other {
                return class;
            }
            if let Some(inner) = io_err.get_ref() {
                let inner_class = classify_error_chain_checked(inner, phase);
                if inner_class != RetryClass::Permanent {
                    return inner_class;
                }
            }
        }
        cur = cause.source();
    }

    RetryClass::Permanent
}

fn classify_io_kind_in_phase(kind: io::ErrorKind, phase: CommitPhase) -> RetryClass {
    use io::ErrorKind as K;

    match (phase, kind) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("wrapped: {0}")]
    struct Wrapper(#[source] Box<dyn Error + Send + Sync + 'static>);

    #[test]
    fn corrupt_fact_short_circuits_permanent_at_any_depth_in_source_chain() {
        // 1. Direct DataIntegrityError
        let direct = DataIntegrityError::new("orders", "status", "invalid enum");
        assert_eq!(
            direct.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(classify_error_chain(&direct), RetryClass::Permanent);

        // 2. DataIntegrityError wrapping a transient IO error (DataIntegrityError is outer)
        let corrupt_wrapping_io = DataIntegrityError::decode(
            "orders",
            "payload",
            io::Error::new(io::ErrorKind::BrokenPipe, "pipe broke"),
        );
        assert_eq!(
            classify_error_chain(&corrupt_wrapping_io),
            RetryClass::Permanent
        );

        // 3. Transient IO error wrapping a DataIntegrityError (DataIntegrityError is inner!)
        let io_wrapping_corrupt = io::Error::new(
            io::ErrorKind::BrokenPipe,
            DataIntegrityError::new("orders", "checksum", "mismatch"),
        );
        assert_eq!(
            io_wrapping_corrupt.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            classify_error_chain(&io_wrapping_corrupt),
            RetryClass::Permanent
        );

        // 4. Deeply nested inside UnknownOutcomeError + Wrapper + ApplicationError
        let deep = ApplicationError::unavailable("DOWN", "temp").with_source(
            UnknownOutcomeError::with_source(
                "commit lost",
                Wrapper(Box::new(DataIntegrityError::new(
                    "ledger", "rows", "corrupt",
                ))),
            ),
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(&deep, CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(&deep, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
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
        assert_eq!(
            unknown.retry_class(CommitPhase::BeforeCommit),
            RetryClass::UnknownOutcome
        );
        assert!(
            !unknown
                .retry_class(CommitPhase::BeforeCommit)
                .may_retry_safely()
        );
        assert!(
            unknown
                .retry_class(CommitPhase::BeforeCommit)
                .is_unknown_outcome()
        );

        let app_unknown = ApplicationError::internal_with_source(unknown);
        assert_eq!(
            SafeDiagnosticError::retry_class(&app_unknown, CommitPhase::BeforeCommit),
            RetryClass::UnknownOutcome
        );
        assert_eq!(
            classify_error_chain(&app_unknown),
            RetryClass::UnknownOutcome
        );

        // ApplicationError semantic kinds.
        assert_eq!(
            SafeDiagnosticError::retry_class(
                &ApplicationError::rate_limited("RATE", "slow down"),
                CommitPhase::BeforeCommit
            ),
            RetryClass::Transient
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(
                &ApplicationError::service_not_ready("not ready"),
                CommitPhase::BeforeCommit
            ),
            RetryClass::Transient
        );
        for permanent_err in [
            ApplicationError::bad_request("BAD", "bad"),
            ApplicationError::unsupported_operation("NO_OP", "not allowed"),
            ApplicationError::unsupported_media_type("BAD_MEDIA", "bad media"),
            ApplicationError::internal("BUG", "boom"),
        ] {
            assert_eq!(
                SafeDiagnosticError::retry_class(&permanent_err, CommitPhase::BeforeCommit),
                RetryClass::Permanent
            );
            assert_eq!(
                classify_error_chain_in_phase(&permanent_err, CommitPhase::DuringCommit),
                RetryClass::Permanent
            );
        }
        assert_eq!(
            SafeDiagnosticError::retry_class(
                &ApplicationError::internal_with_source(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "reset"
                )),
                CommitPhase::BeforeCommit
            ),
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
            ApplicationError::timeout("REQ_TIMEOUT", "timed out"),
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
            io::Error::other(DataIntegrityError::new("items", "state", "unknown variant"));
        assert_eq!(
            classify_error_chain_in_phase(&wrapped_corrupt, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        // serde_json error is permanent.
        let json_err = serde_json::from_str::<serde_json::Value>("{bad").unwrap_err();
        assert_eq!(classify_error_chain(&json_err), RetryClass::Permanent);
    }

    #[derive(Debug, thiserror::Error)]
    #[error("synthetic diagnostic error")]
    struct SyntheticDiagnosticError {
        before: RetryClass,
        during: RetryClass,
        #[source]
        source: Option<Box<dyn Error + Send + Sync + 'static>>,
    }

    impl SafeDiagnosticError for SyntheticDiagnosticError {
        fn retry_class(&self, phase: CommitPhase) -> RetryClass {
            match phase {
                CommitPhase::BeforeCommit => self.before,
                CommitPhase::DuringCommit => self.during,
            }
        }
    }

    #[test]
    fn internal_with_diagnostic_preserves_retry_snapshot_and_honors_corrupt_fact_override() {
        let diag = SyntheticDiagnosticError {
            before: RetryClass::Transient,
            during: RetryClass::UnknownOutcome,
            source: None,
        };
        let app_err = ApplicationError::internal_with_diagnostic(diag);
        assert_eq!(
            SafeDiagnosticError::retry_class(&app_err, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(&app_err, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        // Nested inside a wrapper error, classify_error_chain_in_phase still honors the snapshot.
        let wrapped = Wrapper(Box::new(app_err));
        assert_eq!(
            classify_error_chain_in_phase(&wrapped, CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            classify_error_chain_in_phase(&wrapped, CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );

        // Replacing source with `with_source` clears the stale snapshot.
        let replaced = ApplicationError::internal_with_diagnostic(SyntheticDiagnosticError {
            before: RetryClass::Transient,
            during: RetryClass::Transient,
            source: None,
        })
        .with_source(io::Error::new(io::ErrorKind::InvalidInput, "bad input"));
        assert_eq!(
            SafeDiagnosticError::retry_class(&replaced, CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );

        // DataIntegrityError inside a diagnostic source ALWAYS overrides to Permanent.
        let corrupt_diag = ApplicationError::internal_with_diagnostic(SyntheticDiagnosticError {
            before: RetryClass::Transient,
            during: RetryClass::UnknownOutcome,
            source: Some(Box::new(DataIntegrityError::new(
                "orders", "amount", "negative",
            ))),
        });
        assert_eq!(
            SafeDiagnosticError::retry_class(&corrupt_diag, CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(&corrupt_diag, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
        assert!(corrupt_diag.is_corrupt_fact());

        // Non-Internal ErrorKind with `with_diagnostic_source` honors exact retry snapshot
        // instead of falling back to coarse ErrorKind classification (e.g., BadGateway -> Transient).
        let bad_gateway_permanent = ApplicationError::bad_gateway("UPSTREAM_400", "Bad Gateway")
            .with_diagnostic_source(SyntheticDiagnosticError {
                before: RetryClass::Permanent,
                during: RetryClass::Permanent,
                source: None,
            });
        assert_eq!(
            SafeDiagnosticError::retry_class(&bad_gateway_permanent, CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            SafeDiagnosticError::retry_class(&bad_gateway_permanent, CommitPhase::DuringCommit),
            RetryClass::Permanent
        );
    }
}

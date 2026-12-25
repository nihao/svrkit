//! Pure readiness state machine and multi-probe concurrent [`ReadinessRegistry`].
//!
//! [`ReadinessState`] is completely pure and deterministic (`pure.rs`): it uses explicit
//! microsecond timestamps (typically sourced from [`crate::clock::EpochClock`]) and produces both
//! a sanitized [`ReadinessSnapshot`] (safe for external HTTP `/health/ready` responses) and
//! detailed internal [`ReadinessReport`] diagnostics.

mod pure;
#[cfg(feature = "tokio")]
mod registry;

pub use pure::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, ReadinessCode,
    ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};

#[cfg(feature = "tokio")]
pub use registry::ReadinessRegistry;

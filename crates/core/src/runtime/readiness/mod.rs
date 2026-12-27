//! Pure readiness state machine and multi-probe concurrent [`ReadinessRegistry`].
//!
//! [`ReadinessState`] is completely pure and deterministic: it uses explicit
//! microsecond timestamps (typically sourced from [`crate::runtime::clock::EpochClock`]) and produces both
//! a sanitized [`ReadinessSnapshot`] (safe for external HTTP `/health/ready` responses) and
//! detailed internal [`ReadinessReport`] diagnostics.

#[cfg(feature = "rt")]
mod registry;
mod state;

#[cfg(feature = "rt")]
pub use registry::ReadinessRegistry;
pub use state::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, ReadinessCode,
    ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};

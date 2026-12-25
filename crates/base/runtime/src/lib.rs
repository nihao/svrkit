#![forbid(unsafe_code)]
//! Runtime primitives for `svrkit`: synchronous zero-Tokio [`clock`], [`cancel`], and
//! pure [`readiness`] state, plus optional `tokio`-gated process lifecycle, concurrent
//! readiness registry, tiered task supervision, and bounded blocking-work executors.

pub mod cancel;
pub mod clock;
pub mod readiness;

#[cfg(feature = "tokio")]
pub mod blocking;
#[cfg(feature = "tokio")]
pub mod lifecycle;
#[cfg(feature = "tokio")]
pub mod outbox;
#[cfg(feature = "tokio")]
pub mod supervisor;

pub use cancel::{CancelOnDrop, CancellationToken, CancelledError};
pub use clock::EpochClock;
pub use readiness::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, ReadinessCode,
    ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};

#[cfg(feature = "tokio")]
pub use blocking::{
    BlockingContext, BlockingError, BlockingExecutor, BlockingExecutorConfig,
    BlockingExecutorStats, BlockingOptions,
};
#[cfg(feature = "tokio")]
pub use lifecycle::{Lifecycle, ShutdownListener, ShutdownSignal};
#[cfg(feature = "tokio")]
pub use outbox::{
    AsyncOutboxStore, BoxOutboxFuture, OutboxStore, OutboxWorker, OutboxWorkerConfig,
};
#[cfg(feature = "tokio")]
pub use readiness::ReadinessRegistry;
#[cfg(feature = "tokio")]
pub use supervisor::{OneShotFailurePolicy, PeriodicTask, TaskSupervisionError, TaskSupervisor};

/// Safe upper bound applied to Tokio timer durations (30 years) so `Instant + Duration`
/// never overflows or panics on extreme caller-supplied budgets such as [`std::time::Duration::MAX`].
pub const MAX_TIMER_DURATION: std::time::Duration =
    std::time::Duration::from_secs(60 * 60 * 24 * 365 * 30);

/// Clamps `duration` to [`MAX_TIMER_DURATION`] so timer calculations never overflow.
#[must_use]
pub fn clamp_timer_duration(duration: std::time::Duration) -> std::time::Duration {
    duration.min(MAX_TIMER_DURATION)
}

/// Computes `start + duration` safely without panicking on [`std::time::Duration::MAX`] or
/// platform `Instant` overflow.
#[cfg(feature = "tokio")]
#[must_use]
pub fn checked_deadline(
    start: tokio::time::Instant,
    duration: std::time::Duration,
) -> tokio::time::Instant {
    start
        .checked_add(clamp_timer_duration(duration))
        .unwrap_or(start)
}

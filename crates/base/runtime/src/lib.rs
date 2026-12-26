#![forbid(unsafe_code)]
//! Runtime primitives for `svrkit`: synchronous zero-Tokio [`clock`], [`cancel`], and
//! pure [`readiness`] state, plus optional `tokio`-gated process lifecycle, concurrent
//! readiness registry, tiered task supervision, and bounded blocking-work executors.

pub mod cancel;
pub mod clock;
pub mod readiness;
pub mod timer;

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
pub use timer::{MAX_TIMER_DURATION, clamp_timer_duration};

#[cfg(feature = "tokio")]
pub use blocking::{
    BlockingContext, BlockingError, BlockingExecutor, BlockingExecutorConfig,
    BlockingExecutorStats, BlockingOptions,
};
#[cfg(feature = "tokio")]
pub use lifecycle::{Lifecycle, ShutdownListener, ShutdownSignal};
#[cfg(feature = "tokio")]
#[expect(
    deprecated,
    reason = "re-export deprecated BoxOutboxFuture alias until 0.5"
)]
pub use outbox::{
    AsyncOutboxStore, BoxOutboxFuture, OutboxStore, OutboxWorker, OutboxWorkerConfig,
};
#[cfg(feature = "tokio")]
pub use readiness::ReadinessRegistry;
#[cfg(feature = "tokio")]
pub use supervisor::{OneShotFailurePolicy, PeriodicTask, TaskSupervisionError, TaskSupervisor};
#[cfg(feature = "tokio")]
pub use timer::checked_deadline;

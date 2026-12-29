//! Runtime primitives for `svrkit`: synchronous zero-Tokio [`clock`], [`cancel`], and
//! pure [`readiness`] state, plus optional `tokio`-gated process lifecycle, concurrent
//! readiness registry, telemetry initialization, tiered task supervision, and bounded
//! blocking-work executors.

pub mod cancel;
pub mod clock;
pub mod readiness;
pub mod timer;

#[cfg(feature = "rt")]
pub mod blocking;
#[cfg(feature = "rt")]
pub mod lifecycle;
#[cfg(feature = "rt")]
pub mod supervisor;
#[cfg(feature = "telemetry")]
pub mod telemetry;

pub use cancel::{CancelOnDrop, CancellationToken, CancelledError};
#[cfg(feature = "rt")]
pub use clock::OsIdGenerator;
pub use clock::{EpochClock, ManualMonotonicClock, MonotonicClock, SystemMonotonicClock};
pub use readiness::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, ReadinessCode,
    ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};
pub use timer::{MAX_TIMER_DURATION, clamp_timer_duration};

#[cfg(feature = "rt")]
pub use blocking::{
    BlockingContext, BlockingDrainTimeout, BlockingError, BlockingExecutor, BlockingExecutorConfig,
    BlockingExecutorStats, BlockingOptions,
};
#[cfg(feature = "rt")]
pub use lifecycle::{Lifecycle, ShutdownListener, ShutdownSignal};
#[cfg(feature = "rt")]
pub use readiness::ReadinessRegistry;
#[cfg(feature = "rt")]
pub use supervisor::{OneShotFailurePolicy, PeriodicTask, TaskSupervisionError, TaskSupervisor};
#[cfg(feature = "telemetry")]
pub use telemetry::{
    DEFAULT_LOG_FILTER, LogFormat, TelemetryConfig, TracingInitError, TracingInitOutcome,
    try_init_tracing,
};
#[cfg(feature = "rt")]
pub use timer::checked_deadline;

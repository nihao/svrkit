#![forbid(unsafe_code)]
//! Runtime primitives for `svrkit`: synchronous zero-Tokio [`clock`], [`cancel`], and
//! pure [`readiness`] state, plus optional `tokio`-gated process lifecycle, concurrent
//! readiness registry, outbox worker, tiered task supervision, and bounded blocking-work executors.

pub mod cancel;
pub mod clock;
pub mod readiness;
pub mod timer;

#[cfg(feature = "tokio")]
pub mod blocking;
#[cfg(feature = "tokio")]
pub mod lifecycle;
#[cfg(feature = "outbox")]
pub mod outbox;
#[cfg(feature = "tokio")]
pub mod supervisor;
#[cfg(feature = "telemetry")]
pub mod telemetry;
#[cfg(feature = "rustls-ring")]
pub mod tls;

pub use cancel::{CancelOnDrop, CancellationToken, CancelledError};
pub use clock::EpochClock;
#[cfg(feature = "tokio")]
pub use clock::OsIdGenerator;
pub use readiness::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, ReadinessCode,
    ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};
pub use timer::{MAX_TIMER_DURATION, clamp_timer_duration};

#[cfg(feature = "tokio")]
pub use blocking::{
    BlockingContext, BlockingDrainTimeout, BlockingError, BlockingExecutor, BlockingExecutorConfig,
    BlockingExecutorStats, BlockingOptions,
};
#[cfg(feature = "tokio")]
pub use lifecycle::{Lifecycle, ShutdownListener, ShutdownSignal};
#[cfg(feature = "outbox")]
pub use outbox::{
    DEFAULT_OUTBOX_JOB_TIMEOUT, DynOutboxStore, MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN,
    MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN, OutboxBatchSummary, OutboxDispatchOutcome,
    OutboxEnqueueOutcome, OutboxFailure, OutboxFailureAction, OutboxJob, OutboxJobSpec,
    OutboxRetryPolicy, OutboxStatus, OutboxStore, OutboxTopic, OutboxValidationError, OutboxWorker,
    OutboxWorkerConfig, decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};
#[cfg(feature = "tokio")]
pub use readiness::ReadinessRegistry;
#[cfg(feature = "tokio")]
pub use supervisor::{OneShotFailurePolicy, PeriodicTask, TaskSupervisionError, TaskSupervisor};
#[cfg(feature = "telemetry")]
pub use telemetry::{
    DEFAULT_LOG_FILTER, LogFormat, TelemetryConfig, TracingInitError, TracingInitOutcome,
    try_init_tracing,
};
#[cfg(feature = "tokio")]
pub use timer::checked_deadline;

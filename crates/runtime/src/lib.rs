#![forbid(unsafe_code)]
//! Runtime primitives for `svrkit`: synchronous zero-Tokio [`clock`], [`cancel`], and
//! pure [`readiness`] state, plus optional `tokio`-gated process lifecycle, concurrent
//! readiness registry, tiered task supervision, and bounded CPU bulkheads.

pub mod cancel;
pub mod clock;
pub mod readiness;

#[cfg(feature = "tokio")]
pub mod blocking;
#[cfg(feature = "tokio")]
pub mod lifecycle;
#[cfg(feature = "tokio")]
pub mod supervisor;

pub use cancel::{CancelOnDrop, CancelToken, CancelledError};
pub use clock::EpochClock;
pub use readiness::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, ProbeCheckResult,
    ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec, PublicReadinessSnapshot,
    ReadinessCode, ReadinessRegistrationError, ReadinessReport, ReadinessSnapshot, ReadinessState,
};

#[cfg(feature = "tokio")]
pub use blocking::{
    CpuControl, CpuError, CpuPool, CpuPoolConfig, CpuPoolStats, CpuRunOptions, run_cpu,
    run_cpu_with, try_run_cpu, try_run_cpu_with,
};
#[cfg(feature = "tokio")]
pub use lifecycle::{Lifecycle, ShutdownListener, ShutdownSignal};
#[cfg(feature = "tokio")]
pub use readiness::{Readiness, ReadinessMonitor, ReadinessRegistry};
#[cfg(feature = "tokio")]
pub use supervisor::{OneShotFailurePolicy, PeriodicTask, TaskSupervisionError, TaskSupervisor};

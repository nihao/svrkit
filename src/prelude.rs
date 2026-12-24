#![forbid(unsafe_code)]
//! Lightweight, selective prelude for common `svrkit` application types.
//!
//! Only high-frequency primitives are included here; feature-gated items activate alongside their
//! corresponding Cargo features so `--no-default-features` stays zero-Tokio.

pub use crate::{
    ApplicationError, CancelOnDrop, CancelToken, CancelledError, ConfigIssues, CorruptFact,
    EpochClock, EpochMicros, EpochMs, EpochSecs, ErrorKind, GridPage, IdempotencyKey,
    IdempotencyMismatchPolicy, IdempotencyPolicy, Page, PageLimit, ProblemAlias, ProblemPolicy,
    PureOrigin, RetryClass, RuntimeEnv, Secret, SecretString, TraceIds, TypedId, ValidationErrors,
    define_id_type,
};

#[cfg(feature = "toml")]
pub use crate::TomlConfigLoader;

#[cfg(feature = "runtime")]
pub use crate::{
    CpuControl, CpuError, CpuPool, CpuPoolConfig, CpuRunOptions, ReadinessRegistry, run_cpu,
    run_cpu_with, try_run_cpu,
};

#[cfg(feature = "http")]
pub use crate::{
    ApiError, AppBuilder, HttpMetricsCollector, HttpStack, IfMatchVersion, ObservationConfig,
    OptionalIdempotencyKey, ParsedJson, ReplyWithEtag, RequiredIdempotencyKey, RouteGroup,
    ServerModule, SseConfig, SseFrame, spawn_sequenced_sse_response, spawn_sse_response,
};

#[cfg(feature = "host")]
pub use crate::{
    HealthInfo, HostBuild, HostContext, HostError, Lifecycle, Readiness, ReadinessMonitor,
    ServerHost, ShutdownSignal, TaskSupervisor, health_router,
};

#[cfg(feature = "test-support")]
pub use crate::{TestContext, TestHost};

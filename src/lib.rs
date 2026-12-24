#![forbid(unsafe_code)]
//! `svrkit` — safe, lightweight Rust HTTP server foundation kit.

pub mod cancel;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod error;
pub mod host;
pub mod http;
pub mod idempotency;
pub mod s3_presign;
#[cfg(feature = "test-support")]
pub mod testing;

pub use cancel::{CancelToken, CancelledError};
pub use clock::EpochClock;
pub use config::{ConfigIssues, EnvError, Secret, SecretString};
pub use error::{DiagnosticFormatter, DiagnosticRedactor, ErrorChain};
pub use host::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, GRACEFUL_SHUTDOWN_TIMEOUT,
    HostContext, HostError, Lifecycle, OriginTlsPolicy, OriginValidationError, Readiness,
    ReadinessMonitor, ServeError, ServerHost, ShutdownListener, ShutdownSignal,
    TaskSupervisionError, TaskSupervisor, serve_with_graceful_shutdown, validate_allowed_origins,
};
pub use http::cors::{CorsConfigError, CorsPolicy};
pub use http::stack::HttpStack;
pub use idempotency::{
    IdempotencyOutcome, StoredIdempotencyError, compute_payload_sha256, evaluate_stored_idempotency,
};
pub use s3_presign::{
    MAX_PRESIGN_EXPIRES_SECS, MAX_SAFE_SEGMENT_LEN, PresignError, PresignPutParams,
    format_amz_timestamps, presign_put_url, uri_encode_component, uri_encode_path,
    validate_safe_path_segment,
};

#![forbid(unsafe_code)]
//! `svrkit` — safe, lightweight Rust HTTP server foundation kit.

pub mod cancel;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod error;
pub mod idempotency;

#[cfg(feature = "ai-client")]
pub mod ai_client;
#[cfg(feature = "host")]
pub mod host;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "s3-presign")]
pub mod s3_presign;
#[cfg(feature = "test-support")]
pub mod testing;

pub use cancel::{CancelToken, CancelledError};
pub use clock::EpochClock;
pub use config::{ConfigIssues, EnvError, Secret, SecretString};
pub use error::{
    DiagnosticFormatter, DiagnosticRedactor, ErrorChain, ErrorKind, ProblemInvalidParam,
    sanitize_server_problem_fields,
};
pub use idempotency::{
    IdempotencyOutcome, StoredIdempotencyError, compute_payload_sha256, evaluate_stored_idempotency,
};

#[cfg(feature = "ai-client")]
pub use ai_client::{
    AiClient, AiClientError, DEFAULT_AI_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    extract_first_choice_content, extract_first_choice_text, resolve_chat_completions_url,
    strip_json_fence,
};
#[cfg(feature = "host")]
pub use host::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, GRACEFUL_SHUTDOWN_TIMEOUT,
    HostBuild, HostContext, HostError, Lifecycle, OriginTlsPolicy, OriginValidationError,
    Readiness, ReadinessMonitor, ReadinessSnapshot, ServeError, ServerHost, ShutdownListener,
    ShutdownSignal, TaskSupervisionError, TaskSupervisor, serve_with_graceful_shutdown,
    validate_allowed_origins,
};
#[cfg(feature = "http")]
pub use http::cors::{CorsConfigError, CorsPolicy};
#[cfg(feature = "http")]
pub use http::module::{AppBuilder, ServerModule, validate_openapi_31_document};
#[cfg(feature = "http")]
pub use http::observation::{
    CURRENT_OBSERVED_CONTEXT, CorrelationIdStrategy, ObservationConfig, ObservationHook,
    ObservedContext, RequestCompletion, RequestOutcome, ResponseMetaSlot, current_correlation_id,
    current_observed_context, current_request_id, scope_observed_context,
    spawn_with_observed_context, with_observation,
};
#[cfg(feature = "http")]
pub use http::problem::problem_json_response;
#[cfg(feature = "http")]
pub use http::stack::HttpStack;
#[cfg(feature = "s3-presign")]
pub use s3_presign::{
    MAX_PRESIGN_EXPIRES_SECS, MAX_SAFE_SEGMENT_LEN, PresignError, PresignPutParams,
    format_amz_timestamps, presign_put_url, uri_encode_component, uri_encode_path,
    validate_safe_path_segment,
};

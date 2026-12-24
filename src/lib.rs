#![forbid(unsafe_code)]
//! `svrkit` — safe, lightweight Rust HTTP server foundation kit.
#![cfg_attr(
    all(doctest, feature = "test-support"),
    doc = include_str!("../README.md")
)]

pub mod prelude;

pub use svrkit_core as core;
pub use svrkit_runtime as runtime;

#[cfg(feature = "auth")]
pub use svrkit_auth as auth;

pub use svrkit_config as config;
pub use svrkit_core::crypto;
pub use svrkit_core::error;
pub use svrkit_core::idempotency;
pub use svrkit_runtime::cancel;
pub use svrkit_runtime::clock;

#[cfg(feature = "client")]
pub use svrkit_client as client;
#[cfg(feature = "client")]
pub use svrkit_client::ai_client;
#[cfg(feature = "db-postgres")]
pub use svrkit_db_postgres as db_postgres;
#[cfg(feature = "db-sqlite")]
pub use svrkit_db_sqlite as db_sqlite;
#[cfg(feature = "host")]
pub use svrkit_host as host;
#[cfg(feature = "http")]
pub use svrkit_http as http;
#[cfg(feature = "mcp")]
pub use svrkit_mcp as mcp;
#[cfg(feature = "openapi")]
pub use svrkit_openapi as openapi;
#[cfg(feature = "s3-presign")]
pub use svrkit_storage as storage;
#[cfg(feature = "s3-presign")]
pub use svrkit_storage::s3_presign;
#[cfg(feature = "test-support")]
pub use svrkit_testing as testing;

pub use cancel::{CancelOnDrop, CancelToken, CancelledError};
pub use clock::EpochClock;
#[cfg(feature = "dotenv")]
pub use config::load_dotenv;
pub use config::{
    ConfigIssues, EnvError, RuntimeEnv, RuntimeEnvParseError, Secret, SecretString,
    SecretTemplateError, TemplateError, deserialize_optional_secret, expand_env_template,
    expand_env_template_os, parse_dotenv_entries, try_expand_env_template,
    validate_dotenv_allowlist, validate_secret_env_template,
};
#[cfg(feature = "toml")]
pub use config::{
    ConfigLoadError, ConfigSource, TomlConfigLoader, interpolate_toml_value, parse_toml_str,
    parse_toml_with_env, parse_toml_with_lookup, parse_toml_with_map, try_interpolate_toml_value,
};
pub use error::{
    ApplicationError, CorruptFact, DiagnosticFormatter, DiagnosticRedactor, ErrorChain,
    ErrorDefinition, ErrorKind, InvalidParameter, ProblemAlias, ProblemDocument,
    ProblemInvalidParam, ProblemLegacyMirror, ProblemPolicy, SafeDiagnostic, TraceIds,
    ValidationErrors, format_safe_diagnostic, render_problem, sanitize_server_problem_fields,
};
pub use idempotency::{
    IdempotencyKey, IdempotencyKeyCharset, IdempotencyKeyError, IdempotencyMismatchPolicy,
    IdempotencyOutcome, IdempotencyPolicy, IdempotencyScope, IdempotencyScopeError,
    StoredIdempotencyError, StoredIdempotencyRecord, compute_payload_sha256,
    compute_payload_sha256_bytes, evaluate_digest_binding, evaluate_idempotency_replay,
    evaluate_stored_idempotency,
};
pub use svrkit_core::define_id_type;
pub use svrkit_core::id::{IdFormatError, MAX_ID_LEN, TypedId};
pub use svrkit_core::origin::PureOrigin;
pub use svrkit_core::pagination::{
    CursorError, GridPage, Page, PageLimit, PageLimitError, decode_bounded_json_cursor,
    decode_optional_bounded_json_cursor, encode_bounded_json_cursor, encode_json_cursor,
};
pub use svrkit_core::retry::{
    ClassifyRetry, CommitPhase, RetryClass, UnknownOutcomeError,
    classify_application_error_in_phase, classify_error_chain, classify_error_chain_in_phase,
    classify_http_status, classify_io_error, classify_io_error_in_phase, classify_sqlstate,
    classify_sqlstate_in_phase, contains_corrupt_fact, is_transient_http_status,
};
pub use svrkit_core::time::{EpochMicros, EpochMs, EpochSecs};
pub use svrkit_runtime::readiness::{
    ProbeCheckResult, ProbeCriticality, ProbeDiagnostic, ProbeOutcome, ProbeSpec,
    PublicReadinessSnapshot, ReadinessCode, ReadinessRegistrationError, ReadinessReport,
    ReadinessState,
};

#[cfg(feature = "runtime")]
pub use runtime::{
    CpuControl, CpuError, CpuPool, CpuPoolConfig, CpuPoolStats, CpuRunOptions,
    OneShotFailurePolicy, PeriodicTask, ReadinessRegistry, run_cpu, run_cpu_with, try_run_cpu,
    try_run_cpu_with,
};

#[cfg(feature = "client")]
pub use ai_client::{
    AiCallError, AiClient, AiClientError, DEFAULT_AI_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    extract_first_choice_content, extract_first_choice_text, resolve_chat_completions_url,
    strip_json_fence,
};
#[cfg(feature = "telemetry-tracing")]
pub use host::telemetry::{
    LogFormat, TracingConfig, TracingInitError, TracingInitOutcome, try_init_tracing,
    try_init_tracing_for_env,
};
#[cfg(feature = "rustls-ring")]
pub use host::telemetry::{
    RustlsProviderStatus, ensure_rustls_ring_provider, is_rustls_ring_provider_installed,
};
#[cfg(feature = "host")]
pub use host::{
    DEFAULT_READINESS_MAX_AGE, DEFAULT_READINESS_REFRESH_INTERVAL, GRACEFUL_SHUTDOWN_TIMEOUT,
    HealthInfo, HealthLiveResponse, HealthReadyResponse, HealthRoutes, HostBuild, HostContext,
    HostError, Lifecycle, OriginTlsPolicy, OriginValidationError, Readiness, ReadinessMonitor,
    ReadinessSnapshot, ReadinessSource, ServeError, ServerHost, ShutdownListener, ShutdownSignal,
    TaskSupervisionError, TaskSupervisor, health_router, liveness_router, readiness_router,
    serve_with_graceful_shutdown, validate_allowed_origins,
};
#[cfg(feature = "http")]
pub use http::cors::{CorsConfigError, CorsPolicy};
#[cfg(feature = "http")]
pub use http::middleware::{
    HttpMetricsCollector, HttpMetricsSnapshot, RateLimitConfig, RateLimiter, SecurityHeadersConfig,
};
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
pub use http::request::{
    IfMatchVersion, IfMatchVersionAllowZero, OptionalIdempotencyKey, ParsedJson,
    PreconditionHeaders, RequiredIdempotencyKey,
};
#[cfg(feature = "http")]
pub use http::response::{
    ApiError, ManualSseClock, ProblemObservation, ProblemPolicyLayer, ReplyWithEtag,
    SequencedSseFrame, SequencedSseHub, SequencedSseSubscription, SseBackpressure, SseClock,
    SseConfig, SseFrame, SseSender, attachment_bytes_response, attachment_response,
    conditional_immutable_response, spawn_sequenced_sse_response, spawn_sse_response,
};
#[cfg(feature = "http")]
pub use http::routing::RouteGroup;
#[cfg(feature = "http")]
pub use http::stack::HttpStack;
#[cfg(feature = "s3-presign")]
pub use s3_presign::{
    MAX_PRESIGN_EXPIRES_SECS, MAX_SAFE_SEGMENT_LEN, PresignError, PresignPutParams,
    PresignPutUnixParams, format_amz_timestamps, format_amz_timestamps_unix, presign_put_url,
    presign_put_url_unix, uri_encode_component, uri_encode_path, validate_safe_path_segment,
};
#[cfg(feature = "test-support")]
pub use testing::{
    CookieJar, SseReadLimits, TestContext, TestCsrfConfig, TestHost, TestRequestBuilder,
    TestResponse, TestStreamResponse,
};

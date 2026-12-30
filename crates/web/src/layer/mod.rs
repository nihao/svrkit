//! Framework-agnostic Tower 0.5 middleware layers (zero `axum` coupling, zero `tokio::task_local!`).

pub mod concurrency;
pub mod context;
pub mod cors;
pub mod csrf;
pub mod extension;
pub mod metrics;
pub mod proxy;
pub mod rate_limit;
pub mod request_context;
pub mod security_headers;

pub(crate) use concurrency::RequestTimedOut;
pub use concurrency::{
    AdmittedSlot, BudgetAcquireError, BudgetKind, ConcurrencyBudget, ConcurrencyLimitBodyFuture,
    ConcurrencyLimitBodyLayer, ConcurrencyLimitBodyService, RequestConcurrencyBudget,
    StreamSubscriptionBudget,
};
pub use context::{
    CorrelationIdStrategy, HEALTH_LIVE_PATH, HEALTH_READY_PATH, MAX_CORRELATION_ID_LEN,
    ProblemObservation, RequestContext, UNMATCHED_ROUTE_LABEL, extract_sanitized_header,
    is_canonical_uuid, is_exempt_health_probe, is_health_probe_path, sanitize_request_id,
};
pub(crate) use context::{
    DiagnosticErrorExtension, build_problem_observation, redactor_addr, serialize_problem_bytes,
};
pub use cors::{CorsLayer, CorsPolicy, CorsPolicyError};
pub use csrf::{
    CsrfEnforcementMode, CsrfOriginGuardLayer, CsrfOriginGuardPolicy, CsrfOriginGuardPolicyError,
    CsrfOriginGuardService, DEFAULT_CSRF_HEADER, NoopSecurityAuditSink, OriginGuardLayer,
    OriginGuardPolicy, OriginGuardService, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, TracingSecurityAuditSink, emit_security_audit,
    verify_origin_and_csrf_headers, verify_unsafe_origin_headers,
};
pub use extension::{ExtensionLayer, ExtensionService};
pub use metrics::{
    HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets, MAX_TRACKED_ROUTE_LABELS,
    RouteMetricsSnapshot,
};
pub use proxy::{CidrParseError, CidrRange, PeerIp, TrustedProxyPolicy};
pub use rate_limit::{
    DEFAULT_RATE_LIMIT_MAX_KEYS, RATE_LIMIT_SHARDS, RateLimitDecision, RateLimitKeyExtractor,
    RateLimitPolicy, RateLimitPolicyError, ShardedGcraRateLimitFuture, ShardedGcraRateLimitLayer,
    ShardedGcraRateLimitService, ShardedGcraRateLimiter,
};
pub use request_context::{
    ContextEnricher, RequestCompletion, RequestContextConfig, RequestContextFuture,
    RequestContextHook, RequestContextLayer, RequestContextService, RequestOutcome,
    ResponseMetaSlot, RouteExtractor,
};
pub use security_headers::{
    HstsConfig, SecurityHeadersConfig, SecurityHeadersLayer, SecurityHeadersService,
};

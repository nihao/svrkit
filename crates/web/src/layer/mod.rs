//! Framework-agnostic Tower 0.5 middleware layers (zero `axum` coupling, zero `tokio::task_local!`).

pub mod concurrency;
pub mod context;
pub mod cors;
pub mod csrf;
pub mod layers;
pub mod metrics;
pub mod rate_limit;
pub mod request_context;

pub(crate) use concurrency::RequestTimedOut;
pub use concurrency::{
    AdmittedSlot, BudgetAcquireError, BudgetKind, ConcurrencyBudget, ConcurrencyLimitBodyFuture,
    ConcurrencyLimitBodyLayer, ConcurrencyLimitBodyService, RequestConcurrencyBudget,
    StreamSubscriptionBudget,
};
pub(crate) use context::DiagnosticErrorExtension;
pub use context::{
    CorrelationIdStrategy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID, HEALTH_LIVE_PATH,
    HEALTH_READY_PATH, MAX_CORRELATION_ID_LEN, PROBLEM_JSON_CONTENT_TYPE, ProblemObservation,
    RequestContext, UNMATCHED_ROUTE_LABEL, extract_sanitized_header, is_canonical_uuid,
    is_exempt_health_probe, is_health_probe_path, sanitize_request_id,
};
pub use cors::{CorsConfigError, CorsPolicy};
pub use csrf::{
    CsrfEnforcementMode, CsrfGuardPolicyError, CsrfOriginGuardLayer, CsrfOriginGuardPolicy,
    CsrfOriginGuardService, DEFAULT_CSRF_HEADER, NoopSecurityAuditSink, OriginGuardLayer,
    OriginGuardPolicy, OriginGuardService, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, TracingSecurityAuditSink, emit_security_audit,
    verify_origin_and_csrf_headers, verify_unsafe_origin_headers,
};
pub use layers::{
    CorsLayer, HstsConfig, RequestBodyLimitLayer, SecurityHeadersConfig, SecurityHeadersLayer,
    SecurityHeadersService,
};
pub use metrics::{
    HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets, MAX_TRACKED_ROUTE_LABELS,
    RouteMetricsSnapshot,
};
pub use rate_limit::{
    CidrParseError, CidrRange, DEFAULT_RATE_LIMIT_MAX_KEYS, ManualMonotonicClock, MonotonicClock,
    PeerIp, RATE_LIMIT_SHARDS, RateLimitDecision, RateLimitKeyExtractor, RateLimitPolicy,
    RateLimitPolicyError, ShardedGcraRateLimitFuture, ShardedGcraRateLimitLayer,
    ShardedGcraRateLimitService, ShardedGcraRateLimiter, SystemMonotonicClock, TrustedProxyPolicy,
};
pub use request_context::{
    ContextEnricher, RequestCompletion, RequestContextConfig, RequestContextFuture,
    RequestContextHook, RequestContextLayer, RequestContextService, RequestOutcome,
    ResponseMetaSlot, RouteExtractor,
};

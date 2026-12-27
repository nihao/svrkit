#![forbid(unsafe_code)]
//! Framework-agnostic Tower 0.5 middleware primitives for `svrkit`:
//! - [`context`]: [`RequestContext`], correlation/request ID sanitization and resolution,
//!   [`DiagnosticErrorExtension`], fail-closed [`ProblemObservation`] metadata, and health/route
//!   constants.
//! - [`request_context`]: zero-`Box::pin` (`pin_project!`), zero-`task_local!`
//!   [`RequestContextLayer`] & [`RequestContextService`] preserving `Service::poll_ready`
//!   backpressure end-to-end, single `http.request` span, once-only redacted `5xx` logging,
//!   RFC 9457 Problem Details re-rendering, and end-of-body completion tracking
//!   ([`CompletionBody`]).
//! - [`concurrency`]: zero-`Box::pin` dual-budget [`ConcurrencyLimitBodyLayer`] separating
//!   [`RequestConcurrencyBudget`] from [`StreamSubscriptionBudget`] with response-body-lifetime
//!   RAII permits ([`PermitBoundBody`]).
//! - [`rate_limit`]: zero-`Box::pin` 64-shard pure-integer monotonic-clock GCRA rate limiter
//!   ([`ShardedGcraRateLimitLayer`]) with flood-resistant eviction and right-hand
//!   [`TrustedProxyPolicy`] client IP extraction.
//! - [`csrf`]: zero-`Box::pin` [`CsrfOriginGuardLayer`] and [`OriginGuardLayer`] enforcing
//!   [`svrkit_http::WebOrigin`] allowlists and constant-time Double-Submit CSRF verification.
//! - [`layers`]: stateless `tower-http` layer re-exports ([`CorsLayer`],
//!   [`RequestBodyLimitLayer`]) and zero-`Box::pin` [`SecurityHeadersLayer`].
//!
//! # Non-Goals
//! - No dependency on `axum` or any mechanism/provider crate (`R2`).
//! - Never uses `tokio::task_local!` to propagate implicit request context.

pub mod concurrency;
pub mod context;
pub mod csrf;
pub mod layers;
pub mod rate_limit;
pub mod request_context;

pub use concurrency::{
    AdmittedSlot, BudgetAcquireError, BudgetKind, ConcurrencyBudget, ConcurrencyLimitBodyFuture,
    ConcurrencyLimitBodyLayer, ConcurrencyLimitBodyService, PermitBoundBody,
    RequestConcurrencyBudget, RequestTimedOut, StreamSubscriptionBudget,
};
pub use context::{
    CorrelationIdStrategy, DiagnosticErrorExtension, HEADER_CORRELATION_ID, HEADER_REQUEST_ID,
    HEALTH_LIVE_PATH, HEALTH_READY_PATH, MAX_CORRELATION_ID_LEN, PROBLEM_JSON_CONTENT_TYPE,
    ProblemObservation, RequestContext, UNMATCHED_ROUTE_LABEL, extract_sanitized_header,
    is_canonical_uuid, is_exempt_health_probe, is_health_probe_path, sanitize_request_id,
};
pub use csrf::{
    CsrfEnforcementMode, CsrfGuardConfigError, CsrfOriginGuardConfig, CsrfOriginGuardLayer,
    CsrfOriginGuardService, DEFAULT_CSRF_HEADER, GuardFuture, NoopSecurityAuditSink,
    OriginGuardConfig, OriginGuardLayer, OriginGuardService, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, TracingSecurityAuditSink, emit_security_audit,
    verify_origin_and_csrf_headers, verify_unsafe_origin_headers,
};
pub use layers::{
    CorsLayer, HstsConfig, RequestBodyLimitLayer, SecurityHeadersConfig, SecurityHeadersLayer,
    SecurityHeadersService,
};
pub use rate_limit::{
    CidrParseError, CidrRange, DEFAULT_RATE_LIMIT_MAX_KEYS, ManualMonotonicClock, MonotonicClock,
    PeerIp, RATE_LIMIT_SHARDS, RateLimitConfig, RateLimitConfigError, RateLimitDecision,
    RateLimitKeyExtractor, ShardedGcraRateLimitFuture, ShardedGcraRateLimitLayer,
    ShardedGcraRateLimitService, ShardedGcraRateLimiter, SystemMonotonicClock, TrustedProxyPolicy,
};
pub use request_context::{
    CompletionBody, RequestCompletion, RequestContextConfig, RequestContextFuture,
    RequestContextHook, RequestContextLayer, RequestContextService, RequestOutcome,
    ResponseMetaSlot,
};

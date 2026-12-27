//! HTTP middleware primitives: dual-budget concurrency admission ([`admission`]), unified
//! Problem-JSON limits/timeouts/fallbacks, lock-free [`HttpMetricsCollector`], 64-shard integer
//! monotonic-clock GCRA [`ShardedGcraRateLimiter`], and security response headers.

pub mod admission;
pub mod future;
pub mod limits;
pub mod metrics;
pub mod rate_limit;
pub mod security_headers;

pub use admission::{
    AdmittedSlot, BodyReadError, BudgetAcquireError, BudgetKind, ConcurrencyBudget,
    ConcurrencyLimitBodyFuture, ConcurrencyLimitBodyLayer, ConcurrencyLimitBodyService,
    PermitBoundBody, RequestConcurrencyBudget, StreamSubscriptionBudget, is_length_limit_error,
    read_bounded_body,
};
pub use future::ResponseFuture;
pub use limits::{
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_dual_concurrency_budget_layer,
    apply_stream_concurrency_budget_layer, apply_timeout_layer, with_problem_fallbacks,
};
pub use metrics::{
    HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets, MAX_TRACKED_ROUTE_LABELS,
    RouteMetricsSnapshot, UNMATCHED_ROUTE_LABEL,
};
pub use rate_limit::{
    CidrParseError, CidrRange, DEFAULT_RATE_LIMIT_MAX_KEYS, ManualMonotonicClock, MonotonicClock,
    PeerIp, RATE_LIMIT_SHARDS, RateLimitConfig, RateLimitConfigError, RateLimitDecision,
    RateLimitKeyExtractor, RateLimitLayer, RateLimitService, RateLimiter,
    ShardedGcraRateLimitFuture, ShardedGcraRateLimitLayer, ShardedGcraRateLimitService,
    ShardedGcraRateLimiter, SystemMonotonicClock, TrustedProxyPolicy, axum_client_ip_extractor,
};
pub use security_headers::{
    HstsConfig, SecurityHeadersConfig, SecurityHeadersLayer, SecurityHeadersService,
    with_security_headers,
};

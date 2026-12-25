//! HTTP middleware primitives: concurrency admission budgets ([`admission`]), unified
//! Problem-JSON limits/timeouts/fallbacks, lock-free [`HttpMetricsCollector`], bounded keyed
//! token-bucket [`RateLimiter`], and security response headers.

pub mod admission;
pub mod future;
pub mod limits;
pub mod metrics;
pub mod rate_limit;
pub mod security_headers;

pub use admission::{
    AdmittedSlot, BodyReadError, BoundedJsonError, BoundedJsonWriter, BudgetAcquireError,
    ConcurrencyBudget, ResponseSlot, is_length_limit_error, json_bytes_response, read_bounded_body,
};
pub use future::ResponseFuture;
pub use limits::{
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_timeout_layer,
    with_problem_fallbacks,
};
pub use metrics::{HttpMetricsCollector, HttpMetricsSnapshot, LatencyBuckets};
pub use rate_limit::{
    DEFAULT_RATE_LIMIT_IDLE_EVICT, DEFAULT_RATE_LIMIT_MAX_KEYS, RateLimitConfig, RateLimitDecision,
    RateLimitKeyExtractor, RateLimitLayer, RateLimiter,
};
pub use security_headers::{
    HstsConfig, SecurityHeadersConfig, SecurityHeadersLayer, with_security_headers,
};

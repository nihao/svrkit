//! Axum router policy defaults, health/readiness routes, and Problem-JSON limit/fallback layers.

pub mod health;
pub mod limits;
pub mod router;

pub use health::{
    HEALTH_CODE_LIVE, HEALTH_CODE_NOT_READY, HEALTH_CODE_READY, HEALTH_LIVE_PATH,
    HEALTH_READY_PATH, HealthInfo, HealthLiveResponse, HealthReadyResponse, HealthRoutes,
    health_router, liveness_response, liveness_router, readiness_response, readiness_router,
};
pub use limits::{
    apply_body_limit_layer, apply_concurrency_budget_layer, apply_dual_concurrency_budget_layer,
    apply_stream_concurrency_budget_layer, apply_timeout_layer, with_problem_fallbacks,
};
pub use router::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_STREAM_SUBSCRIPTIONS,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_TIMEOUT_STATUS, HttpPolicyConfig, RouterPolicyExt,
    with_request_context,
};

#![forbid(unsafe_code)]
//! Composable Axum 0.8 HTTP primitives organized by request lifecycle (`request`, `response`,
//! `middleware`, `routing`, `security`) alongside standalone subsystems (`headers`, `health`,
//! `observation`, `webhook`), built on `svrkit-tower` with zero `tokio::task_local!`.
//!
//! Recommended native composition entry points (also re-exported at the crate root):
//! - [`RouterPolicyExt`] implemented directly for [`axum::Router<S>`] (preserving native Axum
//!   and `utoipa_axum::OpenApiRouter` composition)
//! - [`HttpPolicyConfig`] for production defaults (1 MiB body limit, 512 global in-flight cap
//!   with `/health/live` & `/health/ready` exemption, 15s header timeout, single `http.request`
//!   span via [`RequestContextLayer`], baseline security headers, and unified `404`/`405` RFC 9457
//!   Problem Details fallbacks)
//! - [`health_router`] / [`RouterPolicyExt::with_health_routes`] for standard `/health/live` and
//!   `/health/ready` endpoints
//!
//! # Quick Example
//!
//! ```
//! use axum::Router;
//! use axum::routing::get;
//! use svrkit_axum::{HttpPolicyConfig, RouterPolicyExt as _};
//! use svrkit_runtime::{Lifecycle, ReadinessRegistry};
//!
//! let lifecycle = Lifecycle::default();
//! let registry = ReadinessRegistry::new(lifecycle.signal());
//!
//! let _app: Router = Router::new()
//!     .route("/ping", get(|| async { "pong" }))
//!     .with_health_routes("demo-api", "0.7.0", &registry)
//!     .with_http_policy(HttpPolicyConfig::default().with_trace(false));
//! ```

pub mod headers;
pub mod health;
pub mod middleware;
pub mod observation;
mod problem;
pub mod request;
pub mod response;
pub mod routing;
pub mod security;
pub mod webhook;

pub use health::{HealthReadyResponse, health_router, liveness_router, readiness_router};
pub use observation::{
    ObservationConfig, ObservationHook, RequestContext, RequestContextConfig, RequestContextHook,
    RequestContextLayer,
};
pub use request::{
    CursorQuery, CursorRequest, ExtractedIdempotencyMismatchPolicy, NumberedQuery, NumberedRequest,
    OptionalIdempotencyKey, ParsedJson, Path, Query, RequiredIdempotencyKey,
};
pub use response::{
    ApiError, DiagnosticErrorExtension, IntoApiResult, ProblemObservation, ProblemPolicyLayer,
    ReplyWithEtag, project_idempotent_execution,
};
pub use routing::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_IN_FLIGHT, DEFAULT_MAX_STREAM_SUBSCRIPTIONS,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_TIMEOUT_STATUS, HttpPolicyConfig, RouterPolicyExt,
};
pub use webhook::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, VerifiedWebhook, WebhookVerifyConfig, WebhookVerifyLayer,
    WebhookVerifyService,
};

#![forbid(unsafe_code)]
//! Composable Axum 0.8 HTTP primitives organized by request lifecycle (`request`, `response`,
//! `middleware`, `routing`, `security`) alongside standalone subsystems (`headers`, `health`,
//! `observation`, `stack`, `webhook`).
//!
//! Recommended composition entry points (also re-exported at the crate root):
//! - [`RouterBuilder::new`] for production defaults (1 MiB body limit, 512 global in-flight cap
//!   with health-probe exemption, 15s header timeout, single `http.request` trace span, baseline
//!   [`middleware::SecurityHeadersConfig`], and unified `404`/`405` RFC 9457 Problem Details
//!   fallbacks)
//! - [`RouterBuilder::bare`] for raw native Axum composition with recommended middleware and
//!   implicit fallbacks disabled
//! - [`HttpDefaults`] to customize global defaults via [`RouterBuilder::with_defaults`]
//! - [`health_router`] merged via [`RouterBuilder::merge_stateless`] for standard `/health/live`
//!   and `/health/ready` endpoints
//!
//! # Quick Example
//!
//! ```
//! use axum::routing::get;
//! use svrkit_axum::{HttpDefaults, RouterBuilder, health_router};
//! use svrkit_runtime::{Lifecycle, ReadinessRegistry};
//!
//! let lifecycle = Lifecycle::default();
//! let registry = ReadinessRegistry::new(lifecycle.signal());
//!
//! let _app = RouterBuilder::new()
//!     .route("/ping", get(|| async { "pong" }))
//!     .merge_stateless(health_router("demo-api", "0.5.0", registry))
//!     .with_defaults(HttpDefaults::default().with_trace(false))
//!     .build();
//!
//! let _bare = RouterBuilder::bare()
//!     .route("/ping", get(|| async { "pong" }))
//!     .build();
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
pub mod stack;
pub mod webhook;

pub use health::{HealthReadyResponse, health_router, liveness_router, readiness_router};
pub use observation::{ObservationConfig, ObservedContext};
pub use request::{
    CursorQuery, CursorRequest, IfMatchVersion, NumberedQuery, NumberedRequest,
    OptionalIdempotencyKey, ParsedJson, Path, Query, RequiredIdempotencyKey,
};
pub use response::{
    ApiError, IntoApiResult, ProblemPolicyLayer, ReplyWithEtag, project_idempotent_execution,
};
pub use routing::{RouteGroup, RouteModule, RouterBuilder};
pub use stack::HttpDefaults;
pub use webhook::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, VerifiedWebhook, WebhookVerifyConfig, WebhookVerifyLayer,
    WebhookVerifyService,
};

#![forbid(unsafe_code)]
//! Composable Axum 0.8 HTTP primitives organized by request lifecycle (`request`, `response`,
//! `middleware`, `routing`, `security`) alongside standalone subsystems (`admission`, `cors`,
//! `headers`, `health`, `observation`, `stack`).
//!
//! Recommended composition entry points:
//! - [`routing::RouterBuilder::new`] for production defaults (1 MiB body limit, 15s header
//!   timeout, single `http.request` trace span, baseline [`middleware::SecurityHeadersConfig`],
//!   and unified `404`/`405` RFC 9457 Problem Details fallbacks)
//! - [`routing::RouterBuilder::bare`] for raw native Axum composition with recommended
//!   middleware and implicit fallbacks disabled
//! - [`stack::HttpDefaults`] to customize global defaults via
//!   [`routing::RouterBuilder::with_defaults`]
//! - [`health::health_router`] merged via [`routing::RouterBuilder::merge_stateless`] for
//!   standard `/health/live` and `/health/ready` endpoints
//!
//! # Quick Example
//!
//! ```
//! use axum::routing::get;
//! use svrkit_axum::health::health_router;
//! use svrkit_axum::routing::RouterBuilder;
//! use svrkit_axum::stack::HttpDefaults;
//! use svrkit_runtime::{Lifecycle, ReadinessRegistry};
//!
//! let lifecycle = Lifecycle::default();
//! let registry = ReadinessRegistry::new(lifecycle.signal());
//!
//! let _app = RouterBuilder::new()
//!     .route("/ping", get(|| async { "pong" }))
//!     .merge_stateless(health_router("demo-api", "0.3.0", registry))
//!     .with_defaults(HttpDefaults::default().with_trace(false))
//!     .build();
//!
//! let _bare = RouterBuilder::bare()
//!     .route("/ping", get(|| async { "pong" }))
//!     .build();
//! ```

pub mod headers;
pub mod health;
#[cfg(any(feature = "iam-access", feature = "iam-identity"))]
pub mod iam;
pub mod middleware;
pub mod observation;
mod problem;
pub mod request;
pub mod response;
pub mod routing;
pub mod security;
pub mod stack;
pub mod webhook;

#[deprecated(since = "0.4.0", note = "use `middleware::admission` instead")]
pub use middleware::admission;
#[deprecated(since = "0.4.0", note = "use `security::cors` instead")]
pub use security::cors;
pub use webhook::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, VerifiedWebhook, WebhookVerifyConfig, WebhookVerifyLayer,
    WebhookVerifyService,
};

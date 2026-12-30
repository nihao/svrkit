#![forbid(unsafe_code)]
//! Full-featured in-process HTTP test harness for driving Axum routers without TCP ports.
//!
//! # Quick Start with [`TestContext`]
//!
//! ```
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use std::time::Duration;
//!
//! use axum::Json;
//! use axum::extract::{Extension, State};
//! use axum::http::StatusCode;
//! use axum::routing::get;
//! use serde_json::{Value, json};
//! use svrkit_web::layer::RequestContext;
//! use svrkit_core::{Clock as _, EpochMs};
//! use svrkit_core::runtime::clock::EpochClock;
//! use svrkit_testing::TestContext;
//!
//! #[derive(Clone)]
//! struct AppState {
//!     clock: EpochClock,
//! }
//!
//! let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
//! let client = ctx.build_app(|ctx, app| {
//!     let state = AppState {
//!         clock: ctx.clock().clone(),
//!     };
//!     let app = app.route(
//!         "/time",
//!         get(|State(state): State<AppState>, Extension(obs): Extension<RequestContext>| async move {
//!             Json(json!({
//!                 "app_ms": state.clock.now_ms().as_millis(),
//!                 "observed_ms": obs.started_at_ms(),
//!             }))
//!         }),
//!     );
//!     (state, app)
//! });
//!
//! let r1 = client.get("/time").send().await;
//! r1.assert_status(StatusCode::OK);
//! let v1: Value = r1.json().expect("json");
//! assert_eq!(v1["app_ms"], 1_760_000_000_000_i64);
//! assert_eq!(v1["observed_ms"], 1_760_000_000_000_i64);
//!
//! ctx.advance_clock(Duration::from_secs(30));
//! let r2 = client.get("/time").send().await;
//! let v2: Value = r2.json().expect("json");
//! assert_eq!(v2["app_ms"], 1_760_000_030_000_i64);
//! assert_eq!(v2["observed_ms"], 1_760_000_030_000_i64);
//! assert_eq!(ctx.metrics_snapshot().requests_total, 2);
//! # });
//! ```

pub mod cancel_matrix;
pub mod client;
pub mod context;
pub mod cookies;
pub mod csrf;
pub mod http_client;
pub mod response;
pub mod sse;

pub use cancel_matrix::{CancelMatrixPoll, CancelMatrixReport, YieldOnce, run_cancel_matrix};
pub use client::{
    TestClient, TestRequestBuilder, send_request, send_request_bounded, send_streaming_request,
};
pub use context::TestContext;
pub use cookies::{CookieJar, StoredCookie};
pub use csrf::{CustomCsrfDeriver, TestCsrfConfig, TestCsrfError, TestCsrfMode};
pub use http_client::{RouterExchange, http_client_from_router};
pub use response::{
    DEFAULT_MAX_RESPONSE_BYTES, TestAssertionError, TestResponse, TestResponseError,
    TestStreamError, TestStreamResponse,
};
pub use sse::{SseParseError, SseReadLimits, parse_sse_frames, parse_sse_items};

#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
mod readme_doctests {}

#[cfg(doctest)]
#[doc = include_str!("../../../docs/extending.md")]
mod extending_doctests {}

#[cfg(test)]
mod tests;

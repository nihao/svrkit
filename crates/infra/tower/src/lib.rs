#![forbid(unsafe_code)]
//! Framework-agnostic Tower 0.5 middleware primitives for `svrkit`:
//! - [`context`]: [`RequestContext`], correlation/request ID sanitization and resolution,
//!   [`DiagnosticErrorExtension`], and fail-closed [`ProblemObservation`] metadata.
//! - [`request_context`]: zero-`Box::pin` (`pin_project!`), zero-`task_local!`
//!   [`RequestContextLayer`] & [`RequestContextService`] preserving `Service::poll_ready`
//!   backpressure end-to-end, single `http.request` span, once-only redacted `5xx` logging,
//!   and RFC 9457 Problem Details re-rendering.
//! - [`layers`]: stateless `tower-http` layer re-exports ([`CorsLayer`],
//!   [`RequestBodyLimitLayer`]) and zero-`Box::pin` [`SecurityHeadersLayer`].
//!
//! # Non-Goals
//! - No dependency on `axum` or any mechanism/provider crate (`R2`).
//! - Never uses `tokio::task_local!` to propagate implicit request context.

pub mod context;
pub mod layers;
pub mod request_context;

pub use context::{
    CorrelationIdStrategy, DiagnosticErrorExtension, HEADER_CORRELATION_ID, HEADER_REQUEST_ID,
    MAX_CORRELATION_ID_LEN, PROBLEM_JSON_CONTENT_TYPE, ProblemObservation, RequestContext,
    extract_sanitized_header, is_canonical_uuid, sanitize_request_id,
};
pub use layers::{
    CorsLayer, HstsConfig, RequestBodyLimitLayer, SecurityHeadersConfig, SecurityHeadersLayer,
    SecurityHeadersService,
};
pub use request_context::{
    RequestCompletion, RequestContextConfig, RequestContextFuture, RequestContextHook,
    RequestContextLayer, RequestContextService, RequestOutcome, ResponseMetaSlot,
};

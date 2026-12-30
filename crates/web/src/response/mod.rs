//! Axum HTTP response builders: fail-closed RFC 9457 [`ApiError`], conditional [`Reply`],
//! safe attachment responses, and bounded zero-copy SSE streaming.

mod api_error;
mod conditional;
mod sse;

pub use api_error::{ApiError, IntoApiResult, ProblemPolicyLayer};
pub use conditional::{
    DEFAULT_COOKIE_CACHE_CONTROL, DEFAULT_IMMUTABLE_CACHE_CONTROL, Reply,
    attachment_bytes_response, attachment_response, conditional_cookie_response,
    conditional_immutable_response, project_idempotent_execution,
};
pub use sse::{
    DEFAULT_SSE_CAPACITY, HEADER_X_ACCEL_BUFFERING, SequencedSseFrame, SequencedSseHub,
    SequencedSseSubscription, SseBackpressure, SseClock, SseClosedError, SseConfig, SseSendOutcome,
    SseSender, SseTrySendError, spawn_sequenced_sse_response, spawn_sse_response,
};

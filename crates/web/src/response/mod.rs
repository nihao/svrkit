//! Axum HTTP response builders: fail-closed RFC 9457 [`ApiError`], conditional [`Reply`] /
//! [`ReplyWithEtag`], safe attachment responses, and bounded zero-copy SSE streaming.

pub mod api_error;
pub mod conditional;
pub(crate) mod problem;
pub mod sse;

pub use api_error::{ApiError, IntoApiResult, ProblemPolicyLayer};
pub use conditional::{
    Reply, ReplyWithEtag, attachment_bytes_response, attachment_response,
    conditional_cookie_response, conditional_immutable_response, project_idempotent_execution,
};
pub use sse::{
    DEFAULT_SSE_CAPACITY, HEADER_X_ACCEL_BUFFERING, ManualSseClock, SequencedSseFrame,
    SequencedSseHub, SequencedSseSubscription, SseBackpressure, SseClock, SseClosedError,
    SseConfig, SseSendOutcome, SseSender, SseTrySendError, spawn_sequenced_sse_response,
    spawn_sse_response,
};

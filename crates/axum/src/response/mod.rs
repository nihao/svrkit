//! Unified HTTP response primitives: fail-safe RFC 9457 [`ApiError`], conditional/ETag
//! responses, safe attachment downloads, and bounded backpressure SSE streaming.

pub mod api_error;
pub mod conditional;
pub mod sse;

pub use api_error::{
    ApiError, DiagnosticErrorExtension, IntoApiResult, ProblemObservation, ProblemPolicyLayer,
    trace_ids_from_request_context,
};
pub use conditional::{
    DEFAULT_COOKIE_CACHE_CONTROL, DEFAULT_IMMUTABLE_CACHE_CONTROL, Reply, ReplyWithEtag,
    attachment_bytes_response, attachment_response, conditional_cookie_response,
    conditional_immutable_response, project_idempotent_execution,
};
pub use sse::{
    DEFAULT_SSE_CAPACITY, ManualSseClock, SequencedSseFrame, SequencedSseHub,
    SequencedSseSubscription, SseBackpressure, SseClock, SseClosedError, SseConfig, SseFrame,
    SseSendOutcome, SseSender, SseTrySendError, spawn_sequenced_sse_response, spawn_sse_response,
};

//! Bounded async HTTP/JSON transport with explicit local `rustls` TLS (`ring` + `webpki-roots`),
//! truly incremental streaming, first-byte / chunk-idle / total-wall timeouts, `CancellationToken`
//! preemption, secret/URL/body redaction, and optional zero-port in-memory `axum::Router` dispatch.

pub mod client;
mod config;
mod dispatch;
mod stream;

#[cfg(test)]
mod tests;

pub use client::{
    BoundedReadError, HardenedClientConfig, build_hardened_reqwest_client,
    classify_reqwest_failure_kind, read_bounded_response_bytes,
};
pub use config::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TOTAL_WALL_TIMEOUT, HttpMethod, RequestOptions, TransportConfig, TransportError,
    TransportFailureKind,
};
pub use dispatch::{JsonTransport, RawHttpResponse};
pub use stream::StreamResponse;

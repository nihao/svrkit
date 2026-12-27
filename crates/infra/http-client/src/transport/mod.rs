//! Bounded async HTTP/JSON client with explicit local `rustls` TLS (`ring` + `webpki-roots`),
//! post-DNS IP verification (DNS-rebinding defense), per-hop redirect validation, truly
//! incremental streaming, first-byte / chunk-idle / total-wall timeouts, `CancellationToken`
//! preemption, secret/URL/body redaction, and transport-agnostic [`OutboundExchange`] hooks.

pub mod client;
mod config;
mod dispatch;
mod stream;

#[cfg(test)]
mod tests;

pub use client::{
    BoundedReadError, HardenedClientConfig, PolicyDnsResolver, SystemDnsResolver,
    build_hardened_reqwest_client, classify_reqwest_failure_kind, read_bounded_response_bytes,
};
pub use config::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TOTAL_WALL_TIMEOUT, HttpClientConfig, RequestOptions,
    TransportError, TransportFailureKind,
};
pub use dispatch::{HttpClient, RawHttpResponse};
pub use stream::{ExchangeResponse, OutboundBodyStream, OutboundExchange, StreamResponse};

#![forbid(unsafe_code)]
//! Outbound bounded HTTP/JSON transport, strict syntactic URL hygiene, and HTTP status
//! retryability classification for `svrkit`.
//!
//! # Security Boundary
//!
//! [`HttpBaseUrl::parse`] validates syntactic base-URL hygiene only (strict `http`/`https`,
//! non-empty host, no userinfo/query/fragment/ambiguous paths). It is **not** outbound
//! authorization and is **not** sufficient on its own to prevent SSRF; enforce host/IP/egress
//! policy separately.
//!
//! # Example
//!
//! ```
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use serde_json::{Value, json};
//! use svrkit_http_client::{
//!     HttpBaseUrl, JsonTransport, MockResponse, RequestOptions, TransportConfig,
//! };
//!
//! let transport = JsonTransport::from_handler(TransportConfig::default(), |_req| async {
//!     MockResponse::json(200, &json!({ "ok": true }))
//! });
//!
//! let url = HttpBaseUrl::parse("https://api.example.com/v1/health").unwrap();
//! let body: Value = transport.get(&url, &RequestOptions::new()).await.unwrap();
//! assert_eq!(body["ok"], true);
//! # });
//! ```

#[cfg(feature = "oidc")]
pub mod oidc;
pub mod retry;
pub mod transport;
pub mod url;

pub use retry::{classify_http_status, is_transient_http_status};
pub use transport::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TOTAL_WALL_TIMEOUT, HttpMethod, JsonTransport, MockBody, MockRequest, MockResponse,
    RequestOptions, StreamResponse, TransportConfig, TransportError, TransportFailureKind,
};
pub use url::{HttpBaseUrl, HttpBaseUrlError};

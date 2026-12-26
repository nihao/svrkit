#![forbid(unsafe_code)]
//! Outbound bounded HTTP/JSON transport, strict syntactic URL hygiene, and HTTP status
//! retryability classification for `svrkit`.
//!
//! # Security Boundary
//!
//! [`HttpBaseUrl::parse`] validates syntactic base-URL hygiene only (strict `http`/`https`,
//! non-empty host, no userinfo/query/fragment/ambiguous paths). Attach an [`OutboundUrlPolicy`]
//! via [`TransportConfig::with_outbound_policy`] (or `OidcHttpClient::with_outbound_url_policy`)
//! to enforce host/scheme/private-IP allowlisting prior to any network I/O.
//!
//! # Example
//!
//! ```
//! use std::time::Duration;
//! use svrkit_core::{RetryClass, SecretString};
//! use svrkit_http_client::{
//!     HttpBaseUrl, JsonTransport, RequestOptions, TransportConfig, classify_http_status,
//! };
//!
//! let url = HttpBaseUrl::parse("https://api.example.com/v1/health").unwrap();
//! let config = TransportConfig::default()
//!     .with_first_byte_timeout(Duration::from_secs(5))
//!     .with_no_proxy(true);
//! let transport = JsonTransport::new(config).unwrap();
//! let opts = RequestOptions::new()
//!     .with_bearer_token(SecretString::from_str_value("sk-demo-secret"))
//!     .with_query_param("version", "1");
//!
//! assert_eq!(url.as_str(), "https://api.example.com/v1/health");
//! assert!(!format!("{opts:?}").contains("sk-demo-secret"));
//! assert_eq!(transport.config().first_byte_timeout, Duration::from_secs(5));
//! assert_eq!(classify_http_status(503), RetryClass::Transient);
//! ```

#[cfg(feature = "oidc")]
pub mod oidc;
pub mod retry;
pub mod token_cache;
pub mod transport;

pub use retry::{classify_http_status, is_transient_http_status};
pub use svrkit_http::url::{self, HttpBaseUrl, HttpBaseUrlError};
pub use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};
pub use token_cache::{FetchedToken, SingleflightTokenCache};
pub use transport::{
    BoundedReadError, DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TOTAL_WALL_TIMEOUT, HardenedClientConfig, HttpMethod,
    JsonTransport, RawHttpResponse, RequestOptions, StreamResponse, TransportConfig,
    TransportError, TransportFailureKind, build_hardened_reqwest_client,
    classify_reqwest_failure_kind, read_bounded_response_bytes,
};

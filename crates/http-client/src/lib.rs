#![forbid(unsafe_code)]
//! Outbound bounded HTTP/JSON client, post-DNS IP verification (DNS-rebinding defense), per-hop
//! redirect validation, strict syntactic URL hygiene, and HTTP status retryability classification
//! for `svrkit`.
//!
//! # Security Boundary
//!
//! [`HttpBaseUrl::parse`] validates syntactic base-URL hygiene only (strict `http`/`https`,
//! non-empty host, no userinfo/query/fragment/ambiguous paths). Attach an [`OutboundUrlPolicy`]
//! via [`HttpClientConfig::outbound_policy`] (or `OidcHttpConfig::with_outbound_url_policy`)
//! to enforce host/scheme allowlisting, post-DNS resolved IP verification, and per-hop redirect
//! validation prior to any network I/O.
//!
//! # Example
//!
//! ```
//! use std::time::Duration;
//! use svrkit_core::{RetryClass, SecretString};
//! use svrkit_http_client::{
//!     HttpBaseUrl, HttpClient, HttpClientConfig, RequestOptions, classify_http_status_code,
//! };
//!
//! let url = HttpBaseUrl::parse("https://api.example.com/v1/health").unwrap();
//! let mut config = HttpClientConfig::default();
//! config.first_byte_timeout = Duration::from_secs(5);
//! let client = HttpClient::new(config).unwrap();
//! let opts = RequestOptions::new()
//!     .with_bearer_token(SecretString::from_str_value("sk-demo-secret"))
//!     .with_query_param("version", "1");
//!
//! assert_eq!(url.as_str(), "https://api.example.com/v1/health");
//! assert!(!format!("{opts:?}").contains("sk-demo-secret"));
//! assert!(client.config().no_proxy);
//! assert_eq!(client.config().first_byte_timeout, Duration::from_secs(5));
//! assert_eq!(classify_http_status_code(503), RetryClass::Transient);
//! ```

#[cfg(feature = "oidc")]
pub mod oidc;
pub mod outbound;
pub mod retry;
pub mod token_cache;
pub mod transport;
pub mod url;

pub use http::Method;
pub use outbound::{OutboundUrlError, OutboundUrlPolicy};
pub use retry::{classify_http_status, classify_http_status_code, is_transient_http_status};
pub use token_cache::{FetchedToken, SingleflightTokenCache};
pub use transport::{
    BoundedReadError, DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT,
    DEFAULT_MAX_REDIRECTS, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_TOTAL_WALL_TIMEOUT,
    ExchangeResponse, HardenedClientConfig, HttpClient, HttpClientConfig, OutboundBodyStream,
    OutboundExchange, PolicyDnsResolver, RawHttpResponse, RequestOptions, StreamResponse,
    SystemDnsResolver, TransportError, TransportFailureKind, build_hardened_reqwest_client,
    classify_reqwest_failure_kind, read_bounded_response_bytes,
};
pub use url::{HttpBaseUrl, HttpBaseUrlError};

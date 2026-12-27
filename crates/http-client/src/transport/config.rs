//! HTTP client configuration, per-request options, and sanitized error types.

use std::fmt;
use std::time::Duration;

use svrkit_core::runtime::cancel::CancellationToken;
use svrkit_core::{ApplicationError, ErrorKind, SecretString};
use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};

use crate::url::HttpBaseUrlError;

/// Default timeout waiting for the response status line and headers (`12s`).
pub const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(12);
/// Default idle timeout between consecutive response body chunks (`30s`).
pub const DEFAULT_CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Default total end-to-end wall timeout covering headers and the entire response stream (`60s`).
pub const DEFAULT_TOTAL_WALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Default upper bound on total response body bytes (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum HTTP redirects followed automatically (`0`, disabled).
pub const DEFAULT_MAX_REDIRECTS: usize = 0;

/// Encapsulated configuration for [`super::HttpClient`].
///
/// Secure defaults:
/// - `no_proxy = true` so ambient `HTTP_PROXY`/`HTTPS_PROXY` environment variables cannot
///   silently hijack server egress unless explicitly opted in.
/// - `max_redirects = 0` (redirects disabled unless explicitly bounded).
#[derive(Clone, PartialEq, Eq)]
pub struct HttpClientConfig {
    first_byte_timeout: Duration,
    chunk_idle_timeout: Duration,
    total_wall_timeout: Duration,
    max_response_bytes: usize,
    no_proxy: bool,
    max_redirects: usize,
    outbound_policy: Option<OutboundUrlPolicy>,
    root_ca_pems: Vec<Vec<u8>>,
}

impl fmt::Debug for HttpClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClientConfig")
            .field("first_byte_timeout", &self.first_byte_timeout)
            .field("chunk_idle_timeout", &self.chunk_idle_timeout)
            .field("total_wall_timeout", &self.total_wall_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("no_proxy", &self.no_proxy)
            .field("max_redirects", &self.max_redirects)
            .field("has_outbound_policy", &self.outbound_policy.is_some())
            .field("root_ca_pem_count", &self.root_ca_pems.len())
            .finish()
    }
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
            chunk_idle_timeout: DEFAULT_CHUNK_IDLE_TIMEOUT,
            total_wall_timeout: DEFAULT_TOTAL_WALL_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            no_proxy: true,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            outbound_policy: None,
            root_ca_pems: Vec::new(),
        }
    }
}

impl HttpClientConfig {
    /// Creates an [`HttpClientConfig`] with secure defaults (`no_proxy = true`,
    /// `max_redirects = 0`).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the timeout waiting for response status and headers (first byte).
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = timeout;
        self
    }

    /// Sets the idle timeout between consecutive response body chunks.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = timeout;
        self
    }

    /// Sets the end-to-end wall timeout across request dispatch and the entire response stream.
    #[must_use]
    pub const fn with_total_wall_timeout(mut self, timeout: Duration) -> Self {
        self.total_wall_timeout = timeout;
        self
    }

    /// Sets the maximum allowed response body bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Controls whether system/environment HTTP proxy discovery is disabled (default: `true`).
    #[must_use]
    pub const fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }

    /// Configures a bounded maximum number of HTTP redirects to follow (default: `0`, disabled).
    ///
    /// When `max_redirects > 0`, every hop is re-validated through [`OutboundUrlPolicy`],
    /// `https -> http` downgrades are blocked, and cross-origin redirects never leak credentials.
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Attaches an [`OutboundUrlPolicy`] enforced on every outbound request, redirect hop, and
    /// post-DNS resolved socket IP prior to network I/O.
    #[must_use]
    pub fn with_outbound_policy(mut self, policy: OutboundUrlPolicy) -> Self {
        self.outbound_policy = Some(policy);
        self
    }

    /// Appends a PEM-encoded custom root CA certificate trusted in addition to `webpki-roots`.
    #[must_use]
    pub fn with_root_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_ca_pems.push(pem.into());
        self
    }

    /// Returns the first-byte timeout.
    #[must_use]
    pub const fn first_byte_timeout(&self) -> Duration {
        self.first_byte_timeout
    }

    /// Returns the chunk idle timeout.
    #[must_use]
    pub const fn chunk_idle_timeout(&self) -> Duration {
        self.chunk_idle_timeout
    }

    /// Returns the total end-to-end wall timeout.
    #[must_use]
    pub const fn total_wall_timeout(&self) -> Duration {
        self.total_wall_timeout
    }

    /// Returns the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Returns whether ambient proxy environment variables are ignored.
    #[must_use]
    pub const fn no_proxy(&self) -> bool {
        self.no_proxy
    }

    /// Returns the maximum number of HTTP redirects followed (`0` means disabled).
    #[must_use]
    pub const fn max_redirects(&self) -> usize {
        self.max_redirects
    }

    /// Returns the configured [`OutboundUrlPolicy`], if any.
    #[must_use]
    pub const fn outbound_policy(&self) -> Option<&OutboundUrlPolicy> {
        self.outbound_policy.as_ref()
    }

    /// Returns the configured custom root CA PEM bundles.
    #[must_use]
    pub fn root_ca_pems(&self) -> &[Vec<u8>] {
        &self.root_ca_pems
    }
}

/// Sanitized transport I/O failure classification.
///
/// Intentionally omits raw upstream error strings, URLs, query parameters, and credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailureKind {
    Connect,
    Timeout,
    Redirect,
    Body,
    Decode,
    Request,
    Exchange,
    Other,
}

impl fmt::Display for TransportFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Connect => "connection failed",
            Self::Timeout => "io timeout",
            Self::Redirect => "redirect rejected",
            Self::Body => "response body stream failed",
            Self::Decode => "response body decode failed",
            Self::Request => "request dispatch failed",
            Self::Exchange => "custom outbound exchange failed",
            Self::Other => "transport error",
        };
        f.write_str(label)
    }
}

/// Errors returned by [`super::HttpClient`] and [`super::StreamResponse`].
///
/// Both `Display` and `Debug` are structurally guaranteed never to echo credentials, raw URLs,
/// sensitive query parameters, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(#[from] HttpBaseUrlError),
    #[error("outbound request denied by URL policy: {reason}")]
    OutboundPolicyDenied { reason: &'static str },
    #[error("TLS client configuration failed")]
    TlsConfig,
    #[error("invalid outbound request: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error("request JSON serialization failed")]
    RequestSerialization,
    #[error("request cancelled")]
    Cancelled,
    #[error("timed out waiting for response first byte after {timeout:?}")]
    FirstByteTimeout { timeout: Duration },
    #[error("response stream idle for more than {timeout:?}")]
    ChunkIdleTimeout { timeout: Duration },
    #[error("request exceeded total wall timeout of {timeout:?}")]
    TotalWallTimeout { timeout: Duration },
    #[error("response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("upstream HTTP request failed with status {status}")]
    HttpStatus { status: u16 },
    #[error("response body is not valid UTF-8")]
    InvalidUtf8,
    #[error("response JSON decoding failed")]
    ResponseDeserialization,
    #[error("transport failure: {kind}")]
    Transport { kind: TransportFailureKind },
}

impl TransportError {
    pub(crate) const fn from_outbound_policy_error(err: &OutboundUrlError) -> Self {
        let reason = match err {
            OutboundUrlError::InvalidSyntax(msg) => msg,
            OutboundUrlError::HttpsRequired => "plaintext http:// scheme disallowed",
            OutboundUrlError::PrivateOrLoopbackHost { .. } => "private or loopback host disallowed",
            OutboundUrlError::HostNotAllowed { .. } => "host not permitted by outbound allowlist",
        };
        Self::OutboundPolicyDenied { reason }
    }
}

impl From<TransportError> for ApplicationError {
    fn from(err: TransportError) -> Self {
        match &err {
            TransportError::FirstByteTimeout { .. }
            | TransportError::ChunkIdleTimeout { .. }
            | TransportError::TotalWallTimeout { .. } => Self::new(
                ErrorKind::GatewayTimeout,
                "UPSTREAM_TIMEOUT",
                "Upstream request timed out",
            )
            .with_source(err),
            TransportError::Cancelled => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_CANCELLED",
                "Upstream request cancelled",
            )
            .with_source(err),
            TransportError::HttpStatus { status } if *status == 429 => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_RATE_LIMITED",
                "Upstream service temporarily rate limited",
            )
            .with_source(err),
            TransportError::HttpStatus { status } if *status == 503 => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_UNAVAILABLE",
                "Upstream service unavailable",
            )
            .with_source(err),
            TransportError::HttpStatus { status } if *status == 504 => Self::new(
                ErrorKind::GatewayTimeout,
                "UPSTREAM_TIMEOUT",
                "Upstream request timed out",
            )
            .with_source(err),
            TransportError::HttpStatus { .. }
            | TransportError::ResponseTooLarge { .. }
            | TransportError::InvalidUtf8
            | TransportError::ResponseDeserialization
            | TransportError::Transport { .. } => Self::new(
                ErrorKind::BadGateway,
                "UPSTREAM_ERROR",
                "Upstream service request failed",
            )
            .with_source(err),
            TransportError::InvalidUrl(_)
            | TransportError::OutboundPolicyDenied { .. }
            | TransportError::TlsConfig
            | TransportError::InvalidRequest { .. }
            | TransportError::RequestSerialization => Self::internal_with_source(err),
        }
    }
}

/// Per-request headers, credentials, query pairs, cancellation token, and budget overrides.
#[derive(Clone, Default)]
pub struct RequestOptions {
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) secret_headers: Vec<(String, SecretString)>,
    pub(crate) query: Vec<(String, String)>,
    pub(crate) cancel: Option<CancellationToken>,
    pub(crate) first_byte_timeout: Option<Duration>,
    pub(crate) chunk_idle_timeout: Option<Duration>,
    pub(crate) total_wall_timeout: Option<Duration>,
    pub(crate) max_response_bytes: Option<usize>,
}

impl fmt::Debug for RequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe_headers: Vec<(&str, &str)> = self
            .headers
            .iter()
            .map(|(k, v)| {
                if is_sensitive_header_name(k) {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
            .collect();
        let redacted_secret_headers: Vec<(&str, &str)> = self
            .secret_headers
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        let redacted_query: Vec<(&str, &str)> = self
            .query
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("RequestOptions")
            .field("headers", &safe_headers)
            .field("secret_headers", &redacted_secret_headers)
            .field("query", &redacted_query)
            .field("has_cancel_token", &self.cancel.is_some())
            .field("first_byte_timeout", &self.first_byte_timeout)
            .field("chunk_idle_timeout", &self.chunk_idle_timeout)
            .field("total_wall_timeout", &self.total_wall_timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl RequestOptions {
    /// Creates default options inheriting budgets from [`HttpClientConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a non-secret HTTP header.
    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Adds an `Authorization: Bearer <token>` header stored as a [`SecretString`].
    #[must_use]
    pub fn with_bearer_token(mut self, token: SecretString) -> Self {
        let header_value =
            SecretString::from_str_value(format!("Bearer {}", token.expose_secret()));
        self.secret_headers
            .push(("authorization".to_owned(), header_value));
        self
    }

    /// Adds a credential HTTP header (for example `x-goog-api-key`) stored as a [`SecretString`].
    #[must_use]
    pub fn with_secret_header(mut self, name: impl Into<String>, value: SecretString) -> Self {
        self.secret_headers.push((name.into(), value));
        self
    }

    /// Appends a query parameter pair (such as `("alt", "sse")`) to the request URI.
    #[must_use]
    pub fn with_query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query.push((key.into(), value.into()));
        self
    }

    /// Attaches a cooperative [`CancellationToken`] that preempts both first-byte and streaming reads.
    #[must_use]
    pub fn with_cancel_token(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Overrides the first-byte timeout for this request.
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = Some(timeout);
        self
    }

    /// Overrides the chunk idle timeout for this request.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = Some(timeout);
        self
    }

    /// Overrides the total wall timeout for this request.
    #[must_use]
    pub const fn with_total_wall_timeout(mut self, timeout: Duration) -> Self {
        self.total_wall_timeout = Some(timeout);
        self
    }

    /// Overrides the maximum response body size in bytes for this request.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = Some(max_bytes);
        self
    }

    /// Returns `true` when this request carries custom credential headers that `reqwest` does not
    /// strip automatically on cross-origin redirects (such as `x-api-key` or `x-goog-api-key`).
    pub(crate) fn has_custom_credential_headers(&self) -> bool {
        let is_reqwest_auto_stripped = |name: &str| {
            name.eq_ignore_ascii_case("authorization")
                || name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("cookie")
                || name.eq_ignore_ascii_case("cookie2")
                || name.eq_ignore_ascii_case("www-authenticate")
        };

        self.secret_headers
            .iter()
            .any(|(k, _)| !is_reqwest_auto_stripped(k))
            || self
                .headers
                .iter()
                .any(|(k, _)| is_sensitive_header_name(k) && !is_reqwest_auto_stripped(k))
    }
}

pub(crate) fn has_header(
    headers: &[(String, String)],
    secret_headers: &[(String, SecretString)],
    name: &str,
) -> bool {
    headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
        || secret_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
}

pub(crate) fn is_sensitive_header_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("x-api-key")
        || name.eq_ignore_ascii_case("x-goog-api-key")
        || name.eq_ignore_ascii_case("cookie")
        || name.eq_ignore_ascii_case("set-cookie")
}

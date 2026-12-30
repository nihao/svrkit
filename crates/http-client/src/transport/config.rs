//! HTTP client configuration, per-request options, and sanitized error types.

use std::fmt;
use std::time::Duration;

use crate::outbound::{OutboundUrlError, OutboundUrlPolicy};
use crate::retry::classify_http_status_code;
use svrkit_core::config::{ConfigIssues, ValidateConfig};
use svrkit_core::runtime::cancel::CancellationToken;
use svrkit_core::{
    ApplicationError, CommitPhase, ErrorKind, RetryClass, SafeDiagnosticError, SecretString,
};

use crate::url::HttpBaseUrlError;

/// Default TCP/TLS connect timeout (`5s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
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

/// Configuration for [`super::HttpClient`].
///
/// Flat option bag: construct via [`Self::default`] (secure defaults: `no_proxy = true`,
/// `max_redirects = 0`) and mutate fields directly.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct HttpClientConfig {
    pub connect_timeout: Duration,
    pub first_byte_timeout: Duration,
    pub chunk_idle_timeout: Duration,
    pub total_wall_timeout: Duration,
    pub max_response_bytes: usize,
    pub no_proxy: bool,
    pub max_redirects: usize,
    pub outbound_policy: Option<OutboundUrlPolicy>,
    pub root_ca_pems: Vec<Vec<u8>>,
}

impl fmt::Debug for HttpClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClientConfig")
            .field("connect_timeout", &self.connect_timeout)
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
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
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

    pub(crate) fn validate_strict(&self) -> Result<(), TransportError> {
        let reason = if self.connect_timeout.is_zero() {
            "connect_timeout must be greater than zero"
        } else if self.first_byte_timeout.is_zero() {
            "first_byte_timeout must be greater than zero"
        } else if self.chunk_idle_timeout.is_zero() {
            "chunk_idle_timeout must be greater than zero"
        } else if self.total_wall_timeout.is_zero() {
            "total_wall_timeout must be greater than zero"
        } else if self.max_response_bytes == 0 {
            "max_response_bytes must be greater than zero"
        } else {
            return Ok(());
        };
        Err(TransportError::InvalidConfig { reason })
    }
}

impl ValidateConfig for HttpClientConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.connect_timeout.is_zero() {
            issues.push(
                "http_client.connect_timeout",
                "connect_timeout must be greater than zero",
            );
        }
        if self.first_byte_timeout.is_zero() {
            issues.push(
                "http_client.first_byte_timeout",
                "first_byte_timeout must be greater than zero",
            );
        }
        if self.chunk_idle_timeout.is_zero() {
            issues.push(
                "http_client.chunk_idle_timeout",
                "chunk_idle_timeout must be greater than zero",
            );
        }
        if self.total_wall_timeout.is_zero() {
            issues.push(
                "http_client.total_wall_timeout",
                "total_wall_timeout must be greater than zero",
            );
        }
        if self.max_response_bytes == 0 {
            issues.push(
                "http_client.max_response_bytes",
                "max_response_bytes must be greater than zero",
            );
        }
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
    #[error("invalid HTTP client configuration: {reason}")]
    InvalidConfig { reason: &'static str },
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

impl SafeDiagnosticError for TransportError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::FirstByteTimeout { .. }
            | Self::ChunkIdleTimeout { .. }
            | Self::TotalWallTimeout { .. } => match phase {
                CommitPhase::BeforeCommit => RetryClass::Transient,
                CommitPhase::DuringCommit => RetryClass::UnknownOutcome,
            },
            Self::Transport { kind } => match (phase, kind) {
                (
                    CommitPhase::DuringCommit,
                    TransportFailureKind::Timeout
                    | TransportFailureKind::Body
                    | TransportFailureKind::Other,
                ) => RetryClass::UnknownOutcome,
                (
                    _,
                    TransportFailureKind::Connect
                    | TransportFailureKind::Timeout
                    | TransportFailureKind::Body,
                ) => RetryClass::Transient,
                _ => RetryClass::Permanent,
            },
            Self::HttpStatus { status } => match (phase, classify_http_status_code(*status)) {
                (CommitPhase::DuringCommit, RetryClass::Transient)
                    if matches!(*status, 408 | 502 | 504) =>
                {
                    RetryClass::UnknownOutcome
                }
                (_, class) => class,
            },
            Self::InvalidConfig { .. }
            | Self::InvalidUrl(_)
            | Self::OutboundPolicyDenied { .. }
            | Self::TlsConfig
            | Self::InvalidRequest { .. }
            | Self::RequestSerialization
            | Self::Cancelled
            | Self::ResponseTooLarge { .. }
            | Self::InvalidUtf8
            | Self::ResponseDeserialization => RetryClass::Permanent,
        }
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
            .with_diagnostic_source(err),
            TransportError::Cancelled => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_CANCELLED",
                "Upstream request cancelled",
            )
            .with_diagnostic_source(err),
            TransportError::HttpStatus { status } if *status == 429 => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_RATE_LIMITED",
                "Upstream service temporarily rate limited",
            )
            .with_diagnostic_source(err),
            TransportError::HttpStatus { status } if *status == 503 => Self::new(
                ErrorKind::Unavailable,
                "UPSTREAM_UNAVAILABLE",
                "Upstream service unavailable",
            )
            .with_diagnostic_source(err),
            TransportError::HttpStatus { status } if *status == 504 => Self::new(
                ErrorKind::GatewayTimeout,
                "UPSTREAM_TIMEOUT",
                "Upstream request timed out",
            )
            .with_diagnostic_source(err),
            TransportError::HttpStatus { .. }
            | TransportError::ResponseTooLarge { .. }
            | TransportError::InvalidUtf8
            | TransportError::ResponseDeserialization
            | TransportError::Transport { .. } => Self::new(
                ErrorKind::BadGateway,
                "UPSTREAM_ERROR",
                "Upstream service request failed",
            )
            .with_diagnostic_source(err),
            TransportError::InvalidConfig { .. }
            | TransportError::InvalidUrl(_)
            | TransportError::OutboundPolicyDenied { .. }
            | TransportError::TlsConfig
            | TransportError::InvalidRequest { .. }
            | TransportError::RequestSerialization => Self::internal_with_diagnostic(err),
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
        let header_value = SecretString::new(format!("Bearer {}", token.expose_secret()));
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

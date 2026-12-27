//! Shared hardened `reqwest` + local `rustls` (`ring` + `webpki-roots`) client builder,
//! sanitized error classification, and bounded response body reader.
//!
//! Workspace adapters (such as `oidc` and `svrkit-object-store`) share this single builder so TLS
//! roots, redirect blocking, retry disabling, and process-global `CryptoProvider` isolation stay
//! consistent across the entire workspace.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;

use super::config::{TransportError, TransportFailureKind};

/// Cap on upfront `Vec` preallocation from an untrusted `Content-Length` header (`64 KiB`).
const MAX_INITIAL_RESPONSE_PREALLOC: usize = 64 * 1024;

/// Hardened configuration for constructing a local-TLS `reqwest::Client`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HardenedClientConfig {
    /// Disable system/environment HTTP proxy discovery.
    pub no_proxy: bool,
    /// Optional TCP/TLS connect timeout.
    pub connect_timeout: Option<Duration>,
    /// Optional total request timeout (headers + body).
    pub request_timeout: Option<Duration>,
}

impl HardenedClientConfig {
    /// Creates default hardened client settings (system proxy enabled, no client-level timeouts).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            no_proxy: false,
            connect_timeout: None,
            request_timeout: None,
        }
    }

    /// Disables system/environment HTTP proxy resolution when `no_proxy` is `true`.
    #[must_use]
    pub const fn with_no_proxy(mut self, no_proxy: bool) -> Self {
        self.no_proxy = no_proxy;
        self
    }

    /// Sets the TCP/TLS connect timeout on the underlying `reqwest::Client`.
    #[must_use]
    pub const fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = Some(timeout);
        self
    }

    /// Sets the end-to-end request timeout (headers + body) on the underlying `reqwest::Client`.
    #[must_use]
    pub const fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = Some(timeout);
        self
    }
}

/// Error returned by [`read_bounded_response_bytes`].
///
/// `Display` intentionally omits raw upstream error strings, URLs, and credentials.
#[derive(Debug, thiserror::Error)]
pub enum BoundedReadError {
    #[error("response exceeded maximum size of {max_bytes} bytes")]
    TooLarge { max_bytes: usize },
    #[error("failed to read response body chunk")]
    Reqwest(#[source] reqwest::Error),
}

/// Builds a hardened `reqwest::Client` using an explicit local `rustls` `ring` provider and
/// Mozilla `webpki-roots` trust anchors.
///
/// - Never installs or depends on a process-global `rustls::crypto::CryptoProvider`.
/// - Disables HTTP redirects (`reqwest::redirect::Policy::none()`).
/// - Disables automatic retries (`reqwest::retry::never()`).
/// - Honors `config.no_proxy`, `config.connect_timeout`, and `config.request_timeout`.
static HARDENED_TLS_CONFIG: LazyLock<Option<rustls::ClientConfig>> = LazyLock::new(|| {
    #[expect(
        deprecated,
        reason = "ring provider is explicitly used for portable cmake-free TLS without global CryptoProvider installation"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()
        .map(|b| b.with_root_certificates(root_store).with_no_client_auth())
});

pub fn build_hardened_reqwest_client(
    config: &HardenedClientConfig,
) -> Result<reqwest::Client, TransportError> {
    let tls_config = HARDENED_TLS_CONFIG
        .as_ref()
        .cloned()
        .ok_or(TransportError::TlsConfig)?;

    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never());

    if let Some(timeout) = config.connect_timeout {
        builder = builder.connect_timeout(timeout);
    }
    if let Some(timeout) = config.request_timeout {
        builder = builder.timeout(timeout);
    }
    if config.no_proxy {
        builder = builder.no_proxy();
    }

    builder.build().map_err(|_| TransportError::TlsConfig)
}

/// Classifies a `reqwest::Error` into a sanitized [`TransportFailureKind`] without exposing raw
/// URLs, headers, credentials, or upstream payloads.
#[must_use]
pub fn classify_reqwest_failure_kind(err: &reqwest::Error) -> TransportFailureKind {
    if err.is_timeout() {
        TransportFailureKind::Timeout
    } else if err.is_redirect() {
        TransportFailureKind::Redirect
    } else if err.is_connect() {
        TransportFailureKind::Connect
    } else if err.is_body() {
        TransportFailureKind::Body
    } else if err.is_decode() {
        TransportFailureKind::Decode
    } else if err.is_request() {
        TransportFailureKind::Request
    } else {
        TransportFailureKind::Other
    }
}

pub(crate) fn classify_reqwest_error(err: reqwest::Error) -> TransportError {
    TransportError::Transport {
        kind: classify_reqwest_failure_kind(&err),
    }
}

/// Incrementally reads a `reqwest::Response` body up to `max_bytes`, failing early on both an
/// oversized `Content-Length` header and oversized streamed chunks.
pub async fn read_bounded_response_bytes(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Bytes, BoundedReadError> {
    if let Some(content_len) = response.content_length()
        && content_len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
    {
        return Err(BoundedReadError::TooLarge { max_bytes });
    }

    let initial_cap = response
        .content_length()
        .and_then(|l| usize::try_from(l).ok())
        .map_or(0, |l| l.min(max_bytes).min(MAX_INITIAL_RESPONSE_PREALLOC));
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response.chunk().await.map_err(BoundedReadError::Reqwest)? {
        let next_total = buf.len().checked_add(chunk.len());
        if next_total.is_none_or(|total| total > max_bytes) {
            return Err(BoundedReadError::TooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(Bytes::from(buf))
}

//! Shared hardened `reqwest` + local `rustls` (`ring` + `webpki-roots`) client builder,
//! post-DNS IP-validating resolver (DNS-rebinding defense), per-hop redirect guard, sanitized
//! error classification, and bounded response body reader.
//!
//! Workspace adapters (such as `oidc` and `svrkit-object-store`) share this single builder so TLS
//! roots, DNS-rebinding defenses, redirect guards, retry disabling, and process-global
//! `CryptoProvider` isolation stay consistent across the entire workspace.

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use crate::outbound::{OutboundUrlError, OutboundUrlPolicy};
use bytes::Bytes;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;

use super::config::{TransportError, TransportFailureKind};

/// Cap on upfront `Vec` preallocation from an untrusted `Content-Length` header (`64 KiB`).
const MAX_INITIAL_RESPONSE_PREALLOC: usize = 64 * 1024;

/// Encapsulated hardened configuration for constructing a local-TLS `reqwest::Client`.
///
/// Defaults to `no_proxy = true` and `max_redirects = 0`.
#[derive(Clone, PartialEq, Eq)]
pub struct HardenedClientConfig {
    no_proxy: bool,
    connect_timeout: Option<Duration>,
    request_timeout: Option<Duration>,
    max_redirects: usize,
    same_origin_redirects_only: bool,
    outbound_policy: Option<OutboundUrlPolicy>,
    root_ca_pems: Vec<Vec<u8>>,
}

impl fmt::Debug for HardenedClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HardenedClientConfig")
            .field("no_proxy", &self.no_proxy)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_redirects", &self.max_redirects)
            .field(
                "same_origin_redirects_only",
                &self.same_origin_redirects_only,
            )
            .field("has_outbound_policy", &self.outbound_policy.is_some())
            .field("root_ca_pem_count", &self.root_ca_pems.len())
            .finish()
    }
}

impl Default for HardenedClientConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl HardenedClientConfig {
    /// Creates default hardened client settings (`no_proxy = true`, redirects disabled, no
    /// client-level timeouts).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            no_proxy: true,
            connect_timeout: None,
            request_timeout: None,
            max_redirects: 0,
            same_origin_redirects_only: false,
            outbound_policy: None,
            root_ca_pems: Vec::new(),
        }
    }

    /// Controls whether system/environment HTTP proxy resolution is disabled (default: `true`).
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

    /// Configures a bounded maximum number of HTTP redirects to follow (default: `0`, disabled).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Attaches an [`OutboundUrlPolicy`] enforced both on every resolved DNS socket IP
    /// (DNS-rebinding defense) and on every redirect hop.
    #[must_use]
    pub fn with_outbound_policy(mut self, policy: OutboundUrlPolicy) -> Self {
        self.outbound_policy = Some(policy);
        self
    }

    /// Appends a PEM-encoded custom root CA certificate trusted alongside `webpki-roots`.
    #[must_use]
    pub fn with_root_ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.root_ca_pems.push(pem.into());
        self
    }

    pub(crate) const fn with_same_origin_redirects_only(mut self, same_origin_only: bool) -> Self {
        self.same_origin_redirects_only = same_origin_only;
        self
    }

    /// Returns whether ambient proxy environment variables are disabled.
    #[must_use]
    pub const fn no_proxy(&self) -> bool {
        self.no_proxy
    }

    /// Returns the configured TCP/TLS connect timeout, if any.
    #[must_use]
    pub const fn connect_timeout(&self) -> Option<Duration> {
        self.connect_timeout
    }

    /// Returns the configured end-to-end request timeout, if any.
    #[must_use]
    pub const fn request_timeout(&self) -> Option<Duration> {
        self.request_timeout
    }

    /// Returns the configured maximum number of redirects (`0` means disabled).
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

/// Validates a single post-DNS resolved IP address against [`OutboundUrlPolicy`]'s private,
/// loopback, link-local, CGNAT, NAT64, and reserved-range restrictions.
pub(crate) fn check_resolved_ip(
    policy: &OutboundUrlPolicy,
    ip: IpAddr,
) -> Result<(), OutboundUrlError> {
    let synthetic = match ip {
        IpAddr::V4(v4) => format!("https://{v4}/"),
        IpAddr::V6(v6) => format!("https://[{v6}]/"),
    };
    match policy.check_url(&synthetic) {
        Err(err @ OutboundUrlError::PrivateOrLoopbackHost { .. }) => Err(err),
        // The hostname itself was already authorized by the policy's host allowlist before DNS.
        Ok(_) | Err(OutboundUrlError::HostNotAllowed { .. }) => Ok(()),
        Err(other) => Err(other),
    }
}

#[derive(Debug)]
struct DnsPolicyViolation(&'static str);

impl fmt::Display for DnsPolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl StdError for DnsPolicyViolation {}

/// System async DNS resolver backed by [`tokio::net::lookup_host`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDnsResolver;

impl Resolve for SystemDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|err| -> Box<dyn StdError + Send + Sync> { Box::new(err) })?
                .collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Post-DNS socket IP validating wrapper around any [`reqwest::dns::Resolve`] implementation.
///
/// Defends against DNS Rebinding by verifying every resolved [`SocketAddr`] IP against
/// [`OutboundUrlPolicy`] before any TCP/TLS socket connection is initiated.
#[derive(Debug, Clone)]
pub struct PolicyDnsResolver<R = SystemDnsResolver> {
    inner: R,
    policy: OutboundUrlPolicy,
}

impl PolicyDnsResolver<SystemDnsResolver> {
    /// Creates a [`PolicyDnsResolver`] wrapping [`SystemDnsResolver`].
    #[must_use]
    pub const fn new(policy: OutboundUrlPolicy) -> Self {
        Self {
            inner: SystemDnsResolver,
            policy,
        }
    }
}

impl<R> PolicyDnsResolver<R> {
    /// Wraps a custom [`Resolve`] implementation with post-DNS IP verification.
    #[must_use]
    pub const fn with_resolver(inner: R, policy: OutboundUrlPolicy) -> Self {
        Self { inner, policy }
    }
}

impl<R> Resolve for PolicyDnsResolver<R>
where
    R: Resolve + 'static,
{
    fn resolve(&self, name: Name) -> Resolving {
        let fut = self.inner.resolve(name);
        let policy = self.policy.clone();
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = fut.await?.collect();
            if resolved.is_empty() {
                return Err(
                    Box::new(DnsPolicyViolation("DNS resolution returned no addresses"))
                        as Box<dyn StdError + Send + Sync>,
                );
            }
            for addr in &resolved {
                if check_resolved_ip(&policy, addr.ip()).is_err() {
                    return Err(Box::new(DnsPolicyViolation(
                        "resolved IP address denied by outbound URL policy",
                    )) as Box<dyn StdError + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(resolved.into_iter());
            Ok(iter)
        })
    }
}

#[derive(Debug)]
struct RedirectPolicyViolation(&'static str);

impl fmt::Display for RedirectPolicyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl StdError for RedirectPolicyViolation {}

fn build_redirect_policy(
    max_redirects: usize,
    outbound_policy: Option<OutboundUrlPolicy>,
    same_origin_only: bool,
) -> reqwest::redirect::Policy {
    if max_redirects == 0 {
        return reqwest::redirect::Policy::none();
    }

    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() > max_redirects {
            return attempt.error(RedirectPolicyViolation("redirect hop limit exceeded"));
        }

        let next = attempt.url();
        if !matches!(next.scheme(), "http" | "https") {
            return attempt.error(RedirectPolicyViolation("redirect scheme not permitted"));
        }
        if !next.username().is_empty() || next.password().is_some() {
            return attempt.error(RedirectPolicyViolation(
                "redirect URL with embedded userinfo blocked",
            ));
        }
        if next.port() == Some(0) {
            return attempt.error(RedirectPolicyViolation("redirect URL port 0 blocked"));
        }

        // Never downgrade an HTTPS request chain to plaintext HTTP.
        if attempt
            .previous()
            .iter()
            .any(|prev| prev.scheme() == "https")
            && next.scheme() != "https"
        {
            return attempt.error(RedirectPolicyViolation(
                "https-to-http redirect downgrade blocked",
            ));
        }

        if same_origin_only
            && let Some(prev) = attempt.previous().last()
            && (next.scheme() != prev.scheme()
                || next.host_str() != prev.host_str()
                || next.port_or_known_default() != prev.port_or_known_default())
        {
            return attempt.error(RedirectPolicyViolation(
                "cross-origin redirect blocked for custom credential request",
            ));
        }

        if let Some(policy) = &outbound_policy
            && policy.check_url(next.as_str()).is_err()
        {
            return attempt.error(RedirectPolicyViolation(
                "redirect target denied by outbound URL policy",
            ));
        }

        attempt.follow()
    })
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

static HARDENED_TLS_CONFIG: LazyLock<Option<rustls::ClientConfig>> =
    LazyLock::new(|| build_rustls_client_config(&[]).ok());

fn build_rustls_client_config(
    root_ca_pems: &[Vec<u8>],
) -> Result<rustls::ClientConfig, TransportError> {
    #[expect(
        deprecated,
        reason = "ring provider is explicitly used for portable cmake-free TLS without global CryptoProvider installation"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };

    for pem in root_ca_pems {
        // Validate PEM via reqwest::Certificate::from_pem and add DER certs into the
        // preconfigured rustls RootCertStore (since tls_backend_preconfigured bypasses
        // ClientBuilder::add_root_certificate).
        reqwest::Certificate::from_pem(pem).map_err(|_| TransportError::TlsConfig)?;
        let mut added = 0_usize;
        for cert_res in CertificateDer::pem_slice_iter(pem) {
            let cert = cert_res.map_err(|_| TransportError::TlsConfig)?;
            root_store
                .add(cert)
                .map_err(|_| TransportError::TlsConfig)?;
            added = added.saturating_add(1);
        }
        if added == 0 {
            return Err(TransportError::TlsConfig);
        }
    }

    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| TransportError::TlsConfig)
        .map(|b| b.with_root_certificates(root_store).with_no_client_auth())
}

/// Builds a hardened `reqwest::Client` using an explicit local `rustls` `ring` provider and
/// Mozilla `webpki-roots` trust anchors (plus any custom PEM roots).
///
/// - Never installs or depends on a process-global `rustls::crypto::CryptoProvider`.
/// - Enforces post-DNS socket IP verification via [`PolicyDnsResolver`] when an
///   [`OutboundUrlPolicy`] is configured (DNS-rebinding defense).
/// - Disables HTTP redirects by default (`max_redirects = 0`), or validates every redirect hop
///   against [`OutboundUrlPolicy`] and blocks `https -> http` downgrades when bounded redirects
///   are configured.
/// - Disables automatic retries (`reqwest::retry::never()`).
/// - Honors `no_proxy` (default `true`), `connect_timeout`, and `request_timeout`.
pub fn build_hardened_reqwest_client(
    config: &HardenedClientConfig,
) -> Result<reqwest::Client, TransportError> {
    build_hardened_reqwest_client_with_resolver(config, SystemDnsResolver)
}

pub(crate) fn build_hardened_reqwest_client_with_resolver<R>(
    config: &HardenedClientConfig,
    inner_resolver: R,
) -> Result<reqwest::Client, TransportError>
where
    R: Resolve + 'static,
{
    let tls_config = if config.root_ca_pems.is_empty() {
        HARDENED_TLS_CONFIG
            .as_ref()
            .cloned()
            .ok_or(TransportError::TlsConfig)?
    } else {
        build_rustls_client_config(&config.root_ca_pems)?
    };

    let redirect_policy = build_redirect_policy(
        config.max_redirects,
        config.outbound_policy.clone(),
        config.same_origin_redirects_only,
    );

    let mut builder = reqwest::Client::builder()
        .tls_backend_preconfigured(tls_config)
        .redirect(redirect_policy)
        .retry(reqwest::retry::never());

    if let Some(policy) = &config.outbound_policy {
        builder = builder.dns_resolver(Arc::new(PolicyDnsResolver::with_resolver(
            inner_resolver,
            policy.clone(),
        )));
    }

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

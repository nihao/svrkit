//! Bounded raw HTTP transport implementing `oauth2` v5 [`AsyncHttpClient`] for upstream
//! OAuth 2.0 / OIDC discovery, JWKS, and token exchange calls.
//!
//! # Security Boundary
//!
//! [`OidcHttpClient`] uses local `rustls` (`ring` + `webpki-roots`) TLS without installing a
//! global provider, disables redirects/retries/proxies, enforces post-DNS IP verification
//! (DNS-rebinding defense), bounds connect (`1s`), total request + body timeout (`2s`), and
//! incremental response body size (`64 KiB`), requires `https://` with no userinfo or fragment by
//! default, redacts errors, and passes through raw status/headers/body for 2xx and non-2xx OAuth
//! responses.
//!
//! Products assemble outbound host allowlists (or controlled local test policies) via
//! [`OidcHttpConfig::outbound_policy`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use crate::outbound::{OutboundUrlError, OutboundUrlPolicy};
use oauth2::{AsyncHttpClient, HttpRequest, HttpResponse};
use svrkit_core::config::{ConfigIssues, ValidateConfig};
use svrkit_core::{ApplicationError, CommitPhase, ErrorKind, RetryClass, SafeDiagnosticError};
use url::Url;

use crate::transport::TransportFailureKind;
use crate::transport::client::{
    BoundedReadError, HardenedClientConfig, build_hardened_reqwest_client,
    classify_reqwest_failure_kind, read_bounded_response_bytes,
};

/// Default TCP/TLS connect timeout (`1s`).
pub const DEFAULT_OIDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// Default total wall-clock timeout covering connect, headers, and full response body (`2s`).
pub const DEFAULT_OIDC_TOTAL_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum response body size enforced incrementally per chunk (`64 KiB`).
pub const DEFAULT_OIDC_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Flat dual-class configuration for [`OidcHttpClient`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcHttpConfig {
    /// TCP/TLS connect timeout.
    pub connect_timeout: Duration,
    /// Total end-to-end request + body timeout.
    pub total_timeout: Duration,
    /// Maximum allowed response body size in bytes.
    pub max_response_bytes: usize,
    /// Optional [`OutboundUrlPolicy`] enforced on URL boundaries and post-DNS socket IPs.
    pub outbound_policy: Option<OutboundUrlPolicy>,
}

impl Default for OidcHttpConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_OIDC_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_OIDC_TOTAL_TIMEOUT,
            max_response_bytes: DEFAULT_OIDC_MAX_RESPONSE_BYTES,
            outbound_policy: None,
        }
    }
}

impl OidcHttpConfig {
    /// Creates an [`OidcHttpConfig`] with hardened defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn validate(&self) -> Result<(), OidcHttpError> {
        let reason = if self.connect_timeout.is_zero() {
            "connect_timeout must be non-zero"
        } else if self.total_timeout.is_zero() {
            "total_timeout must be non-zero"
        } else if self.connect_timeout > self.total_timeout {
            "connect_timeout must not exceed total_timeout"
        } else if self.max_response_bytes == 0 {
            "max_response_bytes must be non-zero"
        } else {
            return Ok(());
        };
        Err(OidcHttpError::InvalidConfig { reason })
    }
}

impl ValidateConfig for OidcHttpConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if self.connect_timeout.is_zero() {
            issues.push(
                "oidc_http.connect_timeout",
                "connect_timeout must be non-zero",
            );
        }
        if self.total_timeout.is_zero() {
            issues.push("oidc_http.total_timeout", "total_timeout must be non-zero");
        }
        if !self.connect_timeout.is_zero()
            && !self.total_timeout.is_zero()
            && self.connect_timeout > self.total_timeout
        {
            issues.push(
                "oidc_http.connect_timeout",
                "connect_timeout must not exceed total_timeout",
            );
        }
        if self.max_response_bytes == 0 {
            issues.push(
                "oidc_http.max_response_bytes",
                "max_response_bytes must be non-zero",
            );
        }
    }
}

/// Reason an outbound OIDC request URL was rejected before network I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OidcBoundaryViolation {
    #[error("invalid URL")]
    InvalidUrl,
    #[error("scheme not allowed")]
    SchemeNotAllowed,
    #[error("missing or invalid host")]
    InvalidHost,
    #[error("invalid port")]
    InvalidPort,
    #[error("userinfo forbidden")]
    UserinfoForbidden,
    #[error("fragment forbidden")]
    FragmentForbidden,
    #[error("denied by outbound policy")]
    OutboundPolicyDenied,
}

/// Sanitized errors returned by [`OidcHttpClient`]; structurally never echoes tokens, URLs,
/// query parameters, headers, or response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcHttpError {
    #[error("invalid OIDC HTTP client configuration: {reason}")]
    InvalidConfig { reason: &'static str },
    #[error("TLS client configuration failed")]
    TlsConfig,
    #[error("outbound OIDC request rejected by URL boundary: {violation}")]
    Boundary { violation: OidcBoundaryViolation },
    #[error("outbound OIDC request timed out")]
    Timeout,
    #[error("upstream OIDC response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("upstream OIDC transport failed: {kind}")]
    Transport { kind: TransportFailureKind },
}

impl SafeDiagnosticError for OidcHttpError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Timeout => match phase {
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
            Self::InvalidConfig { .. }
            | Self::TlsConfig
            | Self::Boundary { .. }
            | Self::ResponseTooLarge { .. } => RetryClass::Permanent,
        }
    }
}

impl From<OidcHttpError> for ApplicationError {
    fn from(err: OidcHttpError) -> Self {
        match &err {
            OidcHttpError::Timeout => Self::new(
                ErrorKind::GatewayTimeout,
                "OIDC_UPSTREAM_TIMEOUT",
                "Identity provider request timed out",
            )
            .with_diagnostic_source(err),
            OidcHttpError::ResponseTooLarge { .. } | OidcHttpError::Transport { .. } => Self::new(
                ErrorKind::BadGateway,
                "OIDC_UPSTREAM_ERROR",
                "Identity provider request failed",
            )
            .with_diagnostic_source(err),
            OidcHttpError::InvalidConfig { .. }
            | OidcHttpError::TlsConfig
            | OidcHttpError::Boundary { .. } => Self::internal_with_diagnostic(err),
        }
    }
}

/// Validates an already-parsed [`url::Url`] against strict HTTPS, userinfo, fragment, and
/// non-empty host rules.
///
/// Because `url` is already normalized by [`url::Url::parse`], this helper cannot detect raw
/// syntax stripped or canonicalized during parsing (such as empty `@` userinfo or non-canonical
/// IPv4 literals like `0x7f000001`). Outbound calls through [`OidcHttpClient`] additionally
/// enforce raw [`oauth2::http::Uri`] authority checks and [`OutboundUrlPolicy`] validation.
pub fn validate_oidc_url(url: &Url) -> Result<(), OidcBoundaryViolation> {
    if url.cannot_be_a_base() {
        return Err(OidcBoundaryViolation::InvalidUrl);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcBoundaryViolation::UserinfoForbidden);
    }
    if url.fragment().is_some() {
        return Err(OidcBoundaryViolation::FragmentForbidden);
    }
    if !url.has_host() || url.host_str().is_none_or(str::is_empty) {
        return Err(OidcBoundaryViolation::InvalidHost);
    }
    if url.port() == Some(0) {
        return Err(OidcBoundaryViolation::InvalidPort);
    }
    match url.scheme() {
        "https" => Ok(()),
        _ => Err(OidcBoundaryViolation::SchemeNotAllowed),
    }
}

fn parse_and_validate_request_uri(
    uri: &oauth2::http::Uri,
    policy: Option<&OutboundUrlPolicy>,
) -> Result<Url, OidcBoundaryViolation> {
    let scheme = uri.scheme_str().ok_or(OidcBoundaryViolation::InvalidUrl)?;
    let authority = uri.authority().ok_or(OidcBoundaryViolation::InvalidHost)?;
    let raw_authority = authority.as_str();
    if raw_authority.contains('@') {
        return Err(OidcBoundaryViolation::UserinfoForbidden);
    }
    if raw_authority.ends_with(':') || authority.port_u16() == Some(0) {
        return Err(OidcBoundaryViolation::InvalidPort);
    }
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err(OidcBoundaryViolation::InvalidHost);
    }
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err(OidcBoundaryViolation::SchemeNotAllowed);
    }

    let raw_uri = uri.to_string();
    if !raw_uri.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(OidcBoundaryViolation::InvalidUrl);
    }
    if raw_uri.contains('#') {
        return Err(OidcBoundaryViolation::FragmentForbidden);
    }

    let url = Url::parse(&raw_uri).map_err(|_| OidcBoundaryViolation::InvalidUrl)?;
    if url.cannot_be_a_base() {
        return Err(OidcBoundaryViolation::InvalidUrl);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcBoundaryViolation::UserinfoForbidden);
    }
    if url.fragment().is_some() {
        return Err(OidcBoundaryViolation::FragmentForbidden);
    }
    if !url.has_host() || url.host_str().is_none_or(str::is_empty) {
        return Err(OidcBoundaryViolation::InvalidHost);
    }
    if url.port() == Some(0) {
        return Err(OidcBoundaryViolation::InvalidPort);
    }

    if let Some(custom_policy) = policy {
        custom_policy
            .check_url(url.as_str())
            .map_err(|err| match err {
                OutboundUrlError::HttpsRequired => OidcBoundaryViolation::SchemeNotAllowed,
                OutboundUrlError::PrivateOrLoopbackHost { .. }
                | OutboundUrlError::HostNotAllowed { .. } => {
                    OidcBoundaryViolation::OutboundPolicyDenied
                }
                OutboundUrlError::InvalidSyntax(_) => OidcBoundaryViolation::InvalidUrl,
            })?;
    } else {
        validate_oidc_url(&url)?;
    }

    Ok(url)
}

/// Bounded `reqwest` 0.13 raw HTTP client implementing `oauth2` v5 [`AsyncHttpClient`].
#[derive(Clone)]
pub struct OidcHttpClient {
    client: reqwest::Client,
    config: OidcHttpConfig,
    effective_policy: OutboundUrlPolicy,
}

impl fmt::Debug for OidcHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcHttpClient")
            .field("config", &self.config)
            .finish()
    }
}

impl OidcHttpClient {
    /// Builds a bounded OIDC HTTP client (local `rustls` `ring` + `webpki-roots`, no redirects,
    /// no automatic retries, no proxy, post-DNS IP verification).
    pub fn new(config: OidcHttpConfig) -> Result<Self, OidcHttpError> {
        config.validate()?;
        let effective_policy = config
            .outbound_policy
            .clone()
            .unwrap_or_else(|| OutboundUrlPolicy::new().allow_any_public_host());
        let mut client_cfg = HardenedClientConfig::new();
        client_cfg.no_proxy = true;
        client_cfg.connect_timeout = Some(config.connect_timeout);
        client_cfg.request_timeout = Some(config.total_timeout);
        client_cfg.outbound_policy = Some(effective_policy.clone());
        let client =
            build_hardened_reqwest_client(&client_cfg).map_err(|_| OidcHttpError::TlsConfig)?;
        Ok(Self {
            client,
            config,
            effective_policy,
        })
    }

    /// Builds a bounded OIDC HTTP client with [`OidcHttpConfig::default`].
    pub fn with_defaults() -> Result<Self, OidcHttpError> {
        Self::new(OidcHttpConfig::default())
    }

    #[must_use]
    pub const fn config(&self) -> &OidcHttpConfig {
        &self.config
    }

    /// Executes a bounded raw HTTP request and returns raw status, headers, and bounded body.
    pub async fn send(&self, request: HttpRequest) -> Result<HttpResponse, OidcHttpError> {
        let url = parse_and_validate_request_uri(request.uri(), Some(&self.effective_policy))
            .map_err(|violation| OidcHttpError::Boundary { violation })?;

        let (parts, body) = request.into_parts();
        let response = self
            .client
            .request(parts.method, url)
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(classify_oidc_reqwest_error)?;

        let status = response.status();
        let version = response.version();
        let headers = response.headers().clone();

        let bytes = read_bounded_response_bytes(response, self.config.max_response_bytes)
            .await
            .map_err(|err| match err {
                BoundedReadError::TooLarge { max_bytes } => {
                    OidcHttpError::ResponseTooLarge { max_bytes }
                }
                BoundedReadError::Reqwest(req_err) => classify_oidc_reqwest_error(req_err),
            })?;

        let mut result = oauth2::http::Response::new(bytes.to_vec());
        *result.status_mut() = status;
        *result.version_mut() = version;
        *result.headers_mut() = headers;
        Ok(result)
    }
}

impl<'c> AsyncHttpClient<'c> for OidcHttpClient {
    type Error = OidcHttpError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

fn classify_oidc_reqwest_error(err: reqwest::Error) -> OidcHttpError {
    if err.is_timeout() {
        OidcHttpError::Timeout
    } else {
        OidcHttpError::Transport {
            kind: classify_reqwest_failure_kind(&err),
        }
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oauth2::http::{HeaderValue, Method, Request, StatusCode, header};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    use super::{OidcBoundaryViolation as V, *};

    fn loopback_policy() -> OutboundUrlPolicy {
        OutboundUrlPolicy::new()
            .with_require_https(false)
            .with_deny_private_and_loopback(false)
            .allow_host("127.0.0.1")
    }

    fn test_client(mut cfg: OidcHttpConfig) -> OidcHttpClient {
        cfg.outbound_policy = Some(loopback_policy());
        OidcHttpClient::new(cfg).expect("test client")
    }

    fn req(method: Method, uri: impl AsRef<str>, body: Vec<u8>) -> HttpRequest {
        Request::builder()
            .method(method)
            .uri(uri.as_ref())
            .body(body)
            .expect("request")
    }

    fn assert_redacted(err: &OidcHttpError, forbidden: &[&str]) {
        let rendered = format!("{err} | {err:?}");
        for s in forbidden {
            assert!(!rendered.contains(s), "leaked `{s}` in `{rendered}`");
        }
    }

    async fn spawn_server<F, Fut>(
        count: usize,
        handler: F,
    ) -> (SocketAddr, tokio::task::JoinHandle<()>)
    where
        F: Fn(usize, TcpStream, String) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let task = tokio::spawn(async move {
            for idx in 0..count {
                let (mut s, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0_u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                handler(idx, s, String::from_utf8_lossy(&buf[..n]).into_owned()).await;
            }
        });
        (addr, task)
    }

    async fn write_chunked(s: &mut TcpStream, chunks: &[&[u8]]) {
        let _ = s
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await;
        for c in chunks {
            let hdr = format!("{:x}\r\n", c.len());
            if s.write_all(hdr.as_bytes()).await.is_err()
                || s.write_all(c).await.is_err()
                || s.write_all(b"\r\n").await.is_err()
            {
                return;
            }
        }
        let _ = s.write_all(b"0\r\n\r\n").await;
        let _ = s.shutdown().await;
    }

    #[test]
    fn config_validation_and_local_tls_without_global_provider() {
        let client = OidcHttpClient::with_defaults().expect("builds without global provider");
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
        assert_eq!(client.config().connect_timeout, Duration::from_secs(1));
        assert_eq!(client.config().total_timeout, Duration::from_secs(2));
        assert_eq!(client.config().max_response_bytes, 65536);
        assert!(client.config().outbound_policy.is_none());

        for bad in [
            OidcHttpConfig {
                connect_timeout: Duration::ZERO,
                ..OidcHttpConfig::default()
            },
            OidcHttpConfig {
                total_timeout: Duration::ZERO,
                ..OidcHttpConfig::default()
            },
            OidcHttpConfig {
                connect_timeout: Duration::from_secs(3),
                total_timeout: Duration::from_secs(2),
                ..OidcHttpConfig::default()
            },
            OidcHttpConfig {
                max_response_bytes: 0,
                ..OidcHttpConfig::default()
            },
        ] {
            assert!(matches!(
                OidcHttpClient::new(bad),
                Err(OidcHttpError::InvalidConfig { .. })
            ));
        }
    }

    #[tokio::test]
    async fn enforces_url_boundaries_and_outbound_policy_before_io() {
        let strict = OidcHttpClient::with_defaults().expect("strict");
        let loopback = test_client(OidcHttpConfig::default());

        for ssrf_uri in [
            "https://127.0.0.1:8443/token",
            "https://169.254.169.254/latest",
            "https://[::1]/token",
        ] {
            let err = strict
                .send(req(Method::POST, ssrf_uri, vec![]))
                .await
                .expect_err(ssrf_uri);
            assert_eq!(
                err,
                OidcHttpError::Boundary {
                    violation: V::OutboundPolicyDenied
                },
                "default policy must reject private/loopback IP literal `{ssrf_uri}`"
            );
            assert_redacted(&err, &["127.0.0.1", "169.254.169.254", "::1"]);
        }

        for (raw, exp) in [
            ("https://idp.example/t#frag", Err(V::FragmentForbidden)),
            ("https://idp.example/t#", Err(V::FragmentForbidden)),
            ("http://127.0.0.1:8080/t", Err(V::SchemeNotAllowed)),
            ("https://idp.example/t", Ok(())),
        ] {
            assert_eq!(validate_oidc_url(&Url::parse(raw).expect("url")), exp);
        }

        let secret = "super-secret-token-98765";
        let userinfo = format!("https://user:{secret}@idp.example/token");
        let cases = [
            (false, "http://127.0.0.1:8080/token", V::SchemeNotAllowed),
            (false, "http://idp.example/token", V::SchemeNotAllowed),
            (true, "http://idp.example/token", V::OutboundPolicyDenied),
            (true, "http://localhost:8080/token", V::OutboundPolicyDenied),
            (true, "http://[::1]:8080/token", V::OutboundPolicyDenied),
            (true, "http://127.0.0.2:8080/token", V::OutboundPolicyDenied),
            (false, "ftp://idp.example/token", V::SchemeNotAllowed),
            (false, userinfo.as_str(), V::UserinfoForbidden),
            (false, "https://@idp.example/token", V::UserinfoForbidden),
            (false, "https://idp.example:/token", V::InvalidPort),
            (false, "https://idp.example:0/token", V::InvalidPort),
            (false, "/relative/path", V::InvalidUrl),
        ];
        for (use_loopback, uri, violation) in cases {
            let c = if use_loopback { &loopback } else { &strict };
            let err = c.send(req(Method::GET, uri, vec![])).await.expect_err(uri);
            assert_eq!(err, OidcHttpError::Boundary { violation }, "uri `{uri}`");
            assert_redacted(&err, &[secret, "idp.example"]);
        }

        let gated_cfg = OidcHttpConfig {
            outbound_policy: Some(OutboundUrlPolicy::new().allow_host("allowed.idp.example")),
            ..OidcHttpConfig::default()
        };
        let gated = OidcHttpClient::new(gated_cfg).expect("policy client");
        let denied = gated
            .send(req(
                Method::POST,
                format!("https://blocked.idp.example/token?code={secret}"),
                vec![],
            ))
            .await
            .expect_err("policy must deny");
        assert_eq!(
            denied,
            OidcHttpError::Boundary {
                violation: V::OutboundPolicyDenied
            }
        );
        assert_redacted(&denied, &[secret, "blocked.idp.example"]);

        let app_err: ApplicationError = denied.into();
        assert_eq!(app_err.kind(), ErrorKind::Internal);
        assert!(app_err.is_internal());
    }

    #[tokio::test]
    async fn preserves_raw_oauth_errors_and_disables_redirects() {
        let err_body = r#"{"error":"invalid_grant","error_description":"code expired"}"#;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let (addr, server) = spawn_server(3, move |idx, mut s, raw_req| {
            let hits_srv = Arc::clone(&hits_srv);
            async move {
                let resp = if idx < 2 {
                    assert!(raw_req.starts_with("POST /oauth/token HTTP/1.1"));
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                        err_body.len()
                    )
                } else {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                };
                s.write_all(resp.as_bytes()).await.expect("write");
                let _ = s.shutdown().await;
            }
        })
        .await;

        let client = test_client(OidcHttpConfig::default());
        let mut r = req(
            Method::POST,
            format!("http://{addr}/oauth/token"),
            b"grant_type=authorization_code&code=expired".to_vec(),
        );
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let resp = AsyncHttpClient::call(&client, r).await.expect("raw 400");
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            resp.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("application/json"))
        );
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(resp.body().as_slice(), err_body.as_bytes());

        let oauth_client = oauth2::basic::BasicClient::new(oauth2::ClientId::new("cid".into()))
            .set_token_uri(oauth2::TokenUrl::new(format!("http://{addr}/oauth/token")).expect("u"));
        match oauth_client
            .exchange_code(oauth2::AuthorizationCode::new("expired".into()))
            .request_async(&client)
            .await
            .expect_err("must surface OAuth error")
        {
            oauth2::RequestTokenError::ServerResponse(e) => {
                assert_eq!(
                    *e.error(),
                    oauth2::basic::BasicErrorResponseType::InvalidGrant
                );
                assert_eq!(
                    e.error_description().map(String::as_str),
                    Some("code expired")
                );
            }
            other => panic!("expected ServerResponse(InvalidGrant), got {other:?}"),
        }

        let redir = client
            .send(req(Method::GET, format!("http://{addr}/start"), vec![]))
            .await
            .expect("raw 302");
        assert_eq!(redir.status(), StatusCode::FOUND);
        assert_eq!(
            redir.headers().get(header::LOCATION),
            Some(&HeaderValue::from_static("http://127.0.0.1/target"))
        );
        server.await.expect("server");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn enforces_64kib_limit_on_chunked_and_content_length_without_leaking() {
        let marker = "TOP_SECRET_UPSTREAM_BODY_MARKER";
        let (addr, server) = spawn_server(3, move |idx, mut s, _| async move {
            match idx {
                0 => {
                    let half = vec![b'a'; 32 * 1024];
                    write_chunked(&mut s, &[&half, &half]).await;
                }
                1 => {
                    let mut c1 = marker.as_bytes().to_vec();
                    c1.resize(32 * 1024, b'b');
                    let c2 = vec![b'c'; 32 * 1024 + 1];
                    write_chunked(&mut s, &[&c1, &c2]).await;
                }
                _ => {
                    let hdr = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        DEFAULT_OIDC_MAX_RESPONSE_BYTES + 1
                    );
                    let _ = s.write_all(hdr.as_bytes()).await;
                    let _ = s.shutdown().await;
                }
            }
        })
        .await;

        let client = test_client(OidcHttpConfig::default());
        let exact = client
            .send(req(Method::GET, format!("http://{addr}/exact"), vec![]))
            .await
            .expect("exact 64KiB succeeds");
        assert_eq!(exact.body().len(), DEFAULT_OIDC_MAX_RESPONSE_BYTES);

        let addr_s = addr.to_string();
        for path in ["oversized-chunked", "oversized-content-length"] {
            let err = client
                .send(req(
                    Method::GET,
                    format!("http://{addr}/{path}?token={marker}"),
                    vec![],
                ))
                .await
                .expect_err("64KiB+1 must fail");
            assert_eq!(
                err,
                OidcHttpError::ResponseTooLarge {
                    max_bytes: DEFAULT_OIDC_MAX_RESPONSE_BYTES
                }
            );
            assert_redacted(&err, &[marker, &addr_s]);
        }
        server.await.expect("server");
    }

    #[tokio::test]
    async fn enforces_total_timeout_across_headers_and_body_and_sanitizes_errors() {
        let (addr, server) = spawn_server(2, |idx, mut s, _| async move {
            if idx == 0 {
                tokio::time::sleep(Duration::from_millis(350)).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            } else {
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n")
                    .await;
                tokio::time::sleep(Duration::from_millis(350)).await;
                let _ = s.write_all(b"0\r\n\r\n").await;
            }
        })
        .await;

        let secret = "bearer-secret-leak-check-42";
        let addr_s = addr.to_string();
        let fast = test_client(OidcHttpConfig {
            connect_timeout: Duration::from_millis(100),
            total_timeout: Duration::from_millis(150),
            ..OidcHttpConfig::default()
        });
        for path in ["slow-headers", "slow-body"] {
            let mut r = req(
                Method::POST,
                format!("http://{addr}/{path}?access_token={secret}"),
                format!("client_secret={secret}").into_bytes(),
            );
            r.headers_mut().insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {secret}")).expect("hdr"),
            );
            let err = fast.send(r).await.expect_err("must time out");
            assert_eq!(err, OidcHttpError::Timeout, "case `{path}`");
            assert_redacted(&err, &[secret, &addr_s]);
        }
        server.abort();

        // Duration::MAX must not overflow/panic on send, and connect error must not leak secrets
        let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_addr = closed.local_addr().expect("addr");
        drop(closed);
        let huge = test_client(OidcHttpConfig {
            connect_timeout: Duration::from_secs(1),
            total_timeout: Duration::MAX,
            ..OidcHttpConfig::default()
        });
        let mut r = req(
            Method::POST,
            format!("http://{closed_addr}/token?secret={secret}"),
            format!("refresh_token={secret}").into_bytes(),
        );
        r.headers_mut().insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {secret}")).expect("hdr"),
        );
        let conn_err = huge.send(r).await.expect_err("closed port fails");
        assert_eq!(
            conn_err,
            OidcHttpError::Transport {
                kind: TransportFailureKind::Connect
            }
        );
        assert_redacted(&conn_err, &[secret, &closed_addr.to_string()]);
    }

    #[test]
    fn oidc_error_into_application_error_preserves_phase_retry_snapshot() {
        let too_large: ApplicationError = OidcHttpError::ResponseTooLarge { max_bytes: 64 }.into();
        assert_eq!(
            too_large.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Permanent
        );
        assert_eq!(
            too_large.retry_class(CommitPhase::DuringCommit),
            RetryClass::Permanent
        );

        let timeout: ApplicationError = OidcHttpError::Timeout.into();
        assert_eq!(
            timeout.retry_class(CommitPhase::BeforeCommit),
            RetryClass::Transient
        );
        assert_eq!(
            timeout.retry_class(CommitPhase::DuringCommit),
            RetryClass::UnknownOutcome
        );
    }
}

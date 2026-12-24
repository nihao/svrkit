//! Defensive HTTP security response headers middleware (`nosniff`, `X-Frame-Options`,
//! `Referrer-Policy`, optional HSTS, CSP, and Permissions-Policy).

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::Router;
use axum::http::{HeaderName, HeaderValue, header};
use axum::response::Response;
use tower::{Layer, Service};

/// Strict-Transport-Security (`HSTS`) configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HstsConfig {
    pub max_age_secs: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl HstsConfig {
    /// Creates an HSTS policy with `max_age_secs` and `includeSubDomains = true`.
    #[must_use]
    pub const fn new(max_age_secs: u64) -> Self {
        Self {
            max_age_secs,
            include_subdomains: true,
            preload: false,
        }
    }

    /// Formats the `Strict-Transport-Security` header value.
    #[must_use]
    pub fn format_header_value(self) -> String {
        let mut out = format!("max-age={}", self.max_age_secs);
        if self.include_subdomains {
            out.push_str("; includeSubDomains");
        }
        if self.preload {
            out.push_str("; preload");
        }
        out
    }
}

/// Configuration for [`SecurityHeadersLayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeadersConfig {
    pub content_type_options: Option<Cow<'static, str>>,
    pub frame_options: Option<Cow<'static, str>>,
    pub referrer_policy: Option<Cow<'static, str>>,
    pub hsts: Option<HstsConfig>,
    pub content_security_policy: Option<Cow<'static, str>>,
    pub permissions_policy: Option<Cow<'static, str>>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            content_type_options: Some(Cow::Borrowed("nosniff")),
            frame_options: Some(Cow::Borrowed("DENY")),
            referrer_policy: Some(Cow::Borrowed("no-referrer")),
            hsts: None,
            content_security_policy: None,
            permissions_policy: None,
        }
    }
}

impl SecurityHeadersConfig {
    /// Returns the baseline defensive configuration (`nosniff`, `DENY`, `no-referrer`, no HSTS).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enables or overrides `Strict-Transport-Security`.
    #[must_use]
    pub const fn with_hsts(mut self, hsts: HstsConfig) -> Self {
        self.hsts = Some(hsts);
        self
    }

    /// Overrides or disables `X-Frame-Options`.
    #[must_use]
    pub fn with_frame_options(mut self, value: Option<impl Into<Cow<'static, str>>>) -> Self {
        self.frame_options = value.map(Into::into);
        self
    }

    /// Overrides or disables `Referrer-Policy`.
    #[must_use]
    pub fn with_referrer_policy(mut self, value: Option<impl Into<Cow<'static, str>>>) -> Self {
        self.referrer_policy = value.map(Into::into);
        self
    }

    /// Configures a `Content-Security-Policy` header.
    #[must_use]
    pub fn with_content_security_policy(mut self, value: impl Into<Cow<'static, str>>) -> Self {
        self.content_security_policy = Some(value.into());
        self
    }

    /// Configures a `Permissions-Policy` header.
    #[must_use]
    pub fn with_permissions_policy(mut self, value: impl Into<Cow<'static, str>>) -> Self {
        self.permissions_policy = Some(value.into());
        self
    }

    fn build_header_pairs(&self) -> Vec<(HeaderName, HeaderValue)> {
        let mut pairs = Vec::with_capacity(6);
        if let Some(v) = &self.content_type_options
            && let Ok(hv) = HeaderValue::from_str(v.as_ref())
        {
            pairs.push((header::X_CONTENT_TYPE_OPTIONS, hv));
        }
        if let Some(v) = &self.frame_options
            && let Ok(hv) = HeaderValue::from_str(v.as_ref())
        {
            pairs.push((header::X_FRAME_OPTIONS, hv));
        }
        if let Some(v) = &self.referrer_policy
            && let Ok(hv) = HeaderValue::from_str(v.as_ref())
        {
            pairs.push((header::REFERRER_POLICY, hv));
        }
        if let Some(hsts) = self.hsts
            && let Ok(hv) = HeaderValue::from_str(&hsts.format_header_value())
        {
            pairs.push((header::STRICT_TRANSPORT_SECURITY, hv));
        }
        if let Some(v) = &self.content_security_policy
            && let Ok(hv) = HeaderValue::from_str(v.as_ref())
        {
            pairs.push((header::CONTENT_SECURITY_POLICY, hv));
        }
        if let Some(v) = &self.permissions_policy
            && let Ok(hv) = HeaderValue::from_str(v.as_ref())
        {
            pairs.push((HeaderName::from_static("permissions-policy"), hv));
        }
        pairs
    }
}

/// Tower [`Layer`] attaching defensive HTTP security response headers without overwriting explicit
/// per-route overrides.
#[derive(Debug, Clone)]
pub struct SecurityHeadersLayer {
    headers: std::sync::Arc<Vec<(HeaderName, HeaderValue)>>,
}

impl SecurityHeadersLayer {
    /// Creates a [`SecurityHeadersLayer`] from `config`.
    #[must_use]
    pub fn new(config: SecurityHeadersConfig) -> Self {
        Self {
            headers: std::sync::Arc::new(config.build_header_pairs()),
        }
    }
}

impl Default for SecurityHeadersLayer {
    fn default() -> Self {
        Self::new(SecurityHeadersConfig::default())
    }
}

impl<S> Layer<S> for SecurityHeadersLayer {
    type Service = SecurityHeadersService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityHeadersService {
            inner,
            headers: std::sync::Arc::clone(&self.headers),
        }
    }
}

/// Service produced by [`SecurityHeadersLayer`].
#[derive(Debug, Clone)]
pub struct SecurityHeadersService<S> {
    inner: S,
    headers: std::sync::Arc<Vec<(HeaderName, HeaderValue)>>,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for SecurityHeadersService<S>
where
    S: Service<axum::http::Request<ReqBody>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        let headers = std::sync::Arc::clone(&self.headers);
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut response = fut.await?;
            let resp_headers = response.headers_mut();
            for (name, value) in headers.iter() {
                resp_headers.entry(name).or_insert_with(|| value.clone());
            }
            Ok(response)
        })
    }
}

/// Applies [`SecurityHeadersLayer`] to `router`.
pub fn with_security_headers<S>(router: Router<S>, config: SecurityHeadersConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(SecurityHeadersLayer::new(config))
}

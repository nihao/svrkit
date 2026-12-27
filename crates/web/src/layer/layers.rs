//! Stateless HTTP hardening Tower layers: `tower-http` [`CorsLayer`] and
//! [`RequestBodyLimitLayer`] re-exports plus zero-`Box::pin` [`SecurityHeadersLayer`].

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{HeaderName, HeaderValue, Request, Response, header};
use pin_project_lite::pin_project;
use tower::{Layer, Service};

pub use tower_http::cors::CorsLayer;
pub use tower_http::limit::RequestBodyLimitLayer;

/// Strict-Transport-Security (`HSTS`) configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HstsConfig {
    max_age_secs: u64,
    include_subdomains: bool,
    preload: bool,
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

    #[must_use]
    pub const fn with_include_subdomains(mut self, include: bool) -> Self {
        self.include_subdomains = include;
        self
    }

    #[must_use]
    pub const fn with_preload(mut self, preload: bool) -> Self {
        self.preload = preload;
        self
    }

    #[must_use]
    pub const fn max_age_secs(self) -> u64 {
        self.max_age_secs
    }

    #[must_use]
    pub const fn include_subdomains(self) -> bool {
        self.include_subdomains
    }

    #[must_use]
    pub const fn preload(self) -> bool {
        self.preload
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
    content_type_options: Option<Cow<'static, str>>,
    frame_options: Option<Cow<'static, str>>,
    referrer_policy: Option<Cow<'static, str>>,
    hsts: Option<HstsConfig>,
    content_security_policy: Option<Cow<'static, str>>,
    permissions_policy: Option<Cow<'static, str>>,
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
    headers: Arc<Vec<(HeaderName, HeaderValue)>>,
}

impl SecurityHeadersLayer {
    /// Creates a [`SecurityHeadersLayer`] from `config`.
    #[must_use]
    pub fn new(config: SecurityHeadersConfig) -> Self {
        Self {
            headers: Arc::new(config.build_header_pairs()),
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
            headers: Arc::clone(&self.headers),
        }
    }
}

/// Zero-`Box::pin` service produced by [`SecurityHeadersLayer`].
#[derive(Debug, Clone)]
pub struct SecurityHeadersService<S> {
    inner: S,
    headers: Arc<Vec<(HeaderName, HeaderValue)>>,
}

pin_project! {
    /// Zero-`Box::pin` future returned by [`SecurityHeadersService`].
    pub struct SecurityHeadersFuture<F> {
        #[pin]
        inner: F,
        headers: Arc<Vec<(HeaderName, HeaderValue)>>,
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SecurityHeadersService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = SecurityHeadersFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        SecurityHeadersFuture {
            inner: self.inner.call(req),
            headers: Arc::clone(&self.headers),
        }
    }
}

impl<F, ResBody, E> Future for SecurityHeadersFuture<F>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
{
    type Output = Result<Response<ResBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        match this.inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(mut response)) => {
                let resp_headers = response.headers_mut();
                for (name, value) in this.headers.iter() {
                    resp_headers.entry(name).or_insert_with(|| value.clone());
                }
                Poll::Ready(Ok(response))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;
    use http_body_util::Full;
    use tower::{ServiceBuilder, ServiceExt as _};

    use super::*;

    #[tokio::test]
    async fn security_headers_layer_attaches_defaults_without_overwriting()
    -> Result<(), Box<dyn std::error::Error>> {
        let svc = ServiceBuilder::new()
            .layer(SecurityHeadersLayer::new(
                SecurityHeadersConfig::default().with_hsts(HstsConfig::new(31_536_000)),
            ))
            .service_fn(|_req: Request<Full<Bytes>>| async {
                let mut resp = Response::new(Full::new(Bytes::new()));
                resp.headers_mut().insert(
                    header::X_FRAME_OPTIONS,
                    HeaderValue::from_static("SAMEORIGIN"),
                );
                Ok::<_, Infallible>(resp)
            });

        let resp = svc
            .oneshot(Request::builder().uri("/").body(Full::new(Bytes::new()))?)
            .await?;

        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            resp.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("SAMEORIGIN"))
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY),
            Some(&HeaderValue::from_static("no-referrer"))
        );
        assert_eq!(
            resp.headers().get(header::STRICT_TRANSPORT_SECURITY),
            Some(&HeaderValue::from_static(
                "max-age=31536000; includeSubDomains"
            ))
        );
        Ok(())
    }
}

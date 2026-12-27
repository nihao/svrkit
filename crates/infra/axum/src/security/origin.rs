//! Unsafe-method `Origin` allowlist guard middleware.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::http::{HeaderMap, Method, header};
use axum::response::Response;
use svrkit_core::ApplicationError;
use svrkit_http::origin::{
    OriginCheckError, OriginTlsPolicy, OriginValidationError, WebOrigin, evaluate_origin_allowlist,
    is_safe_http_method, parse_allowed_origins,
};
use tower::{Layer, Service};

use crate::headers::single_header;
use crate::middleware::ResponseFuture;
use crate::observation::RequestContext;
use crate::response::ApiError;

use super::{SecurityAuditKind, SecurityAuditSink, emit_audit};

/// Configuration for [`OriginGuardLayer`] enforcing `Origin` allowlists on unsafe HTTP methods.
#[derive(Clone)]
pub struct OriginGuardConfig {
    allowed_origins: Vec<WebOrigin>,
    require_origin_on_unsafe: bool,
    audit_sink: Option<Arc<dyn SecurityAuditSink>>,
}

impl std::fmt::Debug for OriginGuardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginGuardConfig")
            .field("allowed_origins", &self.allowed_origins)
            .field("require_origin_on_unsafe", &self.require_origin_on_unsafe)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl OriginGuardConfig {
    /// Builds an [`OriginGuardConfig`] validating all allowed origins against `tls_policy`.
    pub fn new<S: AsRef<str>>(
        allowed_origins: &[S],
        tls_policy: OriginTlsPolicy,
    ) -> Result<Self, OriginValidationError> {
        let parsed = parse_allowed_origins(allowed_origins, tls_policy)?;
        Ok(Self {
            allowed_origins: parsed,
            require_origin_on_unsafe: true,
            audit_sink: None,
        })
    }

    /// Configures whether unsafe methods without an `Origin` header are rejected (default `true`).
    #[must_use]
    pub const fn with_require_origin_on_unsafe(mut self, required: bool) -> Self {
        self.require_origin_on_unsafe = required;
        self
    }

    /// Installs a [`SecurityAuditSink`] notified on origin rejections.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn SecurityAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }
}

/// Verifies the `Origin` allowlist for unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`, ...).
pub fn verify_unsafe_origin(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &OriginGuardConfig,
) -> Result<(), ApiError> {
    verify_unsafe_origin_ref(
        method,
        path,
        headers,
        &config.allowed_origins,
        config.require_origin_on_unsafe,
        config.audit_sink.as_ref(),
        None,
    )
}

pub(super) fn verify_unsafe_origin_ref(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    allowed_origins: &[WebOrigin],
    require_origin_on_unsafe: bool,
    audit_sink: Option<&Arc<dyn SecurityAuditSink>>,
    correlation_id: Option<&str>,
) -> Result<(), ApiError> {
    if is_safe_http_method(method.as_str()) {
        return Ok(());
    }

    let origin_header = match single_header(headers, header::ORIGIN) {
        Ok(val) => val,
        Err(_) => {
            emit_audit(
                audit_sink,
                SecurityAuditKind::OriginRejected,
                method,
                path,
                correlation_id,
                "invalid or duplicate Origin header",
            );
            return Err(ApiError::new(ApplicationError::forbidden(
                "ORIGIN_NOT_ALLOWED",
                "Origin header is invalid or duplicate",
            ))
            .with_no_store());
        }
    };

    if let Err(err) =
        evaluate_origin_allowlist(origin_header, allowed_origins, require_origin_on_unsafe)
    {
        let detail = match err {
            OriginCheckError::MissingOrigin => "missing Origin header on unsafe method",
            OriginCheckError::MalformedOrigin => "malformed Origin header",
            OriginCheckError::OriginNotAllowed => "Origin header not in allowlist",
        };
        emit_audit(
            audit_sink,
            SecurityAuditKind::OriginRejected,
            method,
            path,
            correlation_id,
            detail,
        );
        return Err(ApiError::new(ApplicationError::forbidden(
            "ORIGIN_NOT_ALLOWED",
            "Request origin is not allowed",
        ))
        .with_no_store());
    }

    Ok(())
}

/// Tower [`Layer`] enforcing [`OriginGuardConfig`] on unsafe HTTP methods.
#[derive(Debug, Clone)]
pub struct OriginGuardLayer {
    config: Arc<OriginGuardConfig>,
}

impl OriginGuardLayer {
    /// Creates an [`OriginGuardLayer`] from `config`.
    #[must_use]
    pub fn new(config: OriginGuardConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> Layer<S> for OriginGuardLayer {
    type Service = OriginGuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        OriginGuardService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// Service produced by [`OriginGuardLayer`].
#[derive(Debug, Clone)]
pub struct OriginGuardService<S> {
    inner: S,
    config: Arc<OriginGuardConfig>,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for OriginGuardService<S>
where
    S: Service<axum::http::Request<ReqBody>, Response = Response> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = ResponseFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        let corr = req
            .extensions()
            .get::<RequestContext>()
            .map(RequestContext::correlation_id);
        if let Err(err) = verify_unsafe_origin_ref(
            req.method(),
            req.uri().path(),
            req.headers(),
            &self.config.allowed_origins,
            self.config.require_origin_on_unsafe,
            self.config.audit_sink.as_ref(),
            corr,
        ) {
            let response = err.into_response_for_extensions(req.extensions());
            return ResponseFuture::immediate(Ok(response));
        }
        ResponseFuture::boxed(self.inner.call(req))
    }
}

/// Wraps `router` with [`OriginGuardLayer`].
pub fn with_origin_guard<S>(router: Router<S>, config: OriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(OriginGuardLayer::new(config))
}

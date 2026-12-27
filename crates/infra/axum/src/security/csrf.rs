//! Double-Submit CSRF + Origin + `__Host-` Cookie conflict guard middleware.

use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::http::{HeaderMap, HeaderName, Method};
use axum::response::Response;
use svrkit_core::ApplicationError;
use svrkit_http::origin::{
    HostCookieError, OriginTlsPolicy, OriginValidationError, WebOrigin, is_safe_http_method,
    parse_allowed_origins, validate_host_cookie_name,
};
use tower::{Layer, Service};

pub use svrkit_http::csrf::{CsrfError, CsrfPolicy, derive_csrf_token, verify_csrf_token};

use crate::headers::single_header;
use crate::middleware::ResponseFuture;
use crate::observation::RequestContext;
use crate::response::ApiError;

use super::cookie::{extract_host_cookie, reject_conflicting_credentials_ref};
use super::origin::verify_unsafe_origin_ref;
use super::{DEFAULT_CSRF_HEADER, SecurityAuditKind, SecurityAuditSink, emit_audit};

/// Enforcement mode for [`CsrfOriginGuardConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CsrfEnforcementMode {
    /// Every unsafe request must carry a valid `__Host-` session cookie, allowed `Origin`, and
    /// matching Double-Submit CSRF header.
    #[default]
    AlwaysRequireSessionCookie,
    /// Dual-mode API: unsafe requests carrying the session cookie must satisfy `Origin` + CSRF
    /// (and never also carry `Authorization`); pure `Authorization` requests without the session
    /// cookie bypass CSRF enforcement.
    WhenSessionCookiePresent,
}

/// Error returned when constructing [`CsrfOriginGuardConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CsrfGuardConfigError {
    #[error(transparent)]
    Origin(#[from] OriginValidationError),
    #[error(transparent)]
    Cookie(#[from] HostCookieError),
}

/// Configuration for [`CsrfOriginGuardLayer`] combining conflicting-credential rejection,
/// unsafe-method `Origin` allowlisting, `__Host-` session cookie extraction, and `svrkit-http`
/// Double-Submit CSRF verification.
#[derive(Clone)]
pub struct CsrfOriginGuardConfig {
    allowed_origins: Vec<WebOrigin>,
    session_cookie_name: String,
    csrf_header_name: HeaderName,
    csrf_policy: CsrfPolicy,
    mode: CsrfEnforcementMode,
    reject_conflicting_credentials: bool,
    forbidden_headers: Vec<HeaderName>,
    require_origin_on_unsafe: bool,
    audit_sink: Option<Arc<dyn SecurityAuditSink>>,
}

impl std::fmt::Debug for CsrfOriginGuardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfOriginGuardConfig")
            .field("allowed_origins", &self.allowed_origins)
            .field("session_cookie_name", &self.session_cookie_name)
            .field("csrf_header_name", &self.csrf_header_name)
            .field("csrf_policy", &self.csrf_policy)
            .field("mode", &self.mode)
            .field(
                "reject_conflicting_credentials",
                &self.reject_conflicting_credentials,
            )
            .field("require_origin_on_unsafe", &self.require_origin_on_unsafe)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl CsrfOriginGuardConfig {
    /// Creates a new [`CsrfOriginGuardConfig`] validating both `allowed_origins` and the
    /// `__Host-` `session_cookie_name`.
    pub fn new<S: AsRef<str>>(
        allowed_origins: &[S],
        tls_policy: OriginTlsPolicy,
        session_cookie_name: impl Into<String>,
        csrf_policy: CsrfPolicy,
    ) -> Result<Self, CsrfGuardConfigError> {
        let parsed_origins = parse_allowed_origins(allowed_origins, tls_policy)?;
        let session_cookie_name = session_cookie_name.into();
        validate_host_cookie_name(&session_cookie_name)?;
        Ok(Self {
            allowed_origins: parsed_origins,
            session_cookie_name,
            csrf_header_name: HeaderName::from_static(DEFAULT_CSRF_HEADER),
            csrf_policy,
            mode: CsrfEnforcementMode::AlwaysRequireSessionCookie,
            reject_conflicting_credentials: true,
            forbidden_headers: Vec::new(),
            require_origin_on_unsafe: true,
            audit_sink: None,
        })
    }

    /// Overrides the CSRF header name (default `x-csrf-token`).
    #[must_use]
    pub fn with_csrf_header_name(mut self, name: HeaderName) -> Self {
        self.csrf_header_name = name;
        self
    }

    /// Configures [`CsrfEnforcementMode`] (`AlwaysRequireSessionCookie` vs
    /// `WhenSessionCookiePresent`).
    #[must_use]
    pub const fn with_mode(mut self, mode: CsrfEnforcementMode) -> Self {
        self.mode = mode;
        self
    }

    /// Enables or disables rejecting conflicting `Authorization` + session cookie requests
    /// (default `true`).
    #[must_use]
    pub const fn with_reject_conflicting_credentials(mut self, enabled: bool) -> Self {
        self.reject_conflicting_credentials = enabled;
        self
    }

    /// Adds a header name forbidden alongside session/bearer credentials.
    #[must_use]
    pub fn with_forbidden_header(mut self, name: HeaderName) -> Self {
        self.forbidden_headers.push(name);
        self
    }

    /// Configures whether unsafe methods require an `Origin` header (default `true`).
    #[must_use]
    pub const fn with_require_origin_on_unsafe(mut self, required: bool) -> Self {
        self.require_origin_on_unsafe = required;
        self
    }

    /// Attaches a [`SecurityAuditSink`] invoked on every boundary rejection.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn SecurityAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }
}

/// Evaluates conflicting credentials, unsafe-method `Origin` allowlist, `__Host-` session cookie,
/// and `svrkit-http` Double-Submit CSRF token verification.
pub fn verify_origin_and_csrf(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &CsrfOriginGuardConfig,
) -> Result<(), ApiError> {
    verify_origin_and_csrf_with_correlation(method, path, headers, config, None)
}

fn verify_origin_and_csrf_with_correlation(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &CsrfOriginGuardConfig,
    correlation_id: Option<&str>,
) -> Result<(), ApiError> {
    if config.reject_conflicting_credentials
        && let Err(err) = reject_conflicting_credentials_ref(
            headers,
            Some(&config.session_cookie_name),
            &config.forbidden_headers,
        )
    {
        emit_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::ConflictingCredentials,
            method,
            path,
            correlation_id,
            "conflicting authentication credentials rejected",
        );
        return Err(err);
    }

    if is_safe_http_method(method.as_str()) {
        return Ok(());
    }

    let session_cookie = match extract_host_cookie(headers, &config.session_cookie_name) {
        Ok(val) => val,
        Err(err) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::InvalidHostCookie,
                method,
                path,
                correlation_id,
                "invalid or duplicate __Host- session cookie",
            );
            return Err(err);
        }
    };

    let Some(session_binding) = session_cookie else {
        return match config.mode {
            CsrfEnforcementMode::WhenSessionCookiePresent => Ok(()),
            CsrfEnforcementMode::AlwaysRequireSessionCookie => {
                emit_audit(
                    config.audit_sink.as_ref(),
                    SecurityAuditKind::CsrfRejected,
                    method,
                    path,
                    correlation_id,
                    "missing __Host- session cookie for unsafe method",
                );
                Err(ApiError::new(ApplicationError::unauthenticated(
                    "UNAUTHENTICATED",
                    "Session cookie is required",
                ))
                .with_no_store())
            }
        };
    };

    verify_unsafe_origin_ref(
        method,
        path,
        headers,
        &config.allowed_origins,
        config.require_origin_on_unsafe,
        config.audit_sink.as_ref(),
        correlation_id,
    )?;

    let csrf_header = match single_header(headers, &config.csrf_header_name) {
        Ok(Some(val)) => val,
        Ok(None) | Err(_) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::CsrfRejected,
                method,
                path,
                correlation_id,
                "missing or invalid CSRF header",
            );
            return Err(ApiError::new(ApplicationError::forbidden(
                "CSRF_INVALID",
                "CSRF token is missing or invalid",
            ))
            .with_no_store());
        }
    };

    if verify_csrf_token(&config.csrf_policy, &session_binding, csrf_header).is_err() {
        emit_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::CsrfRejected,
            method,
            path,
            correlation_id,
            "CSRF token verification failed",
        );
        return Err(ApiError::new(ApplicationError::forbidden(
            "CSRF_INVALID",
            "CSRF token verification failed",
        ))
        .with_no_store());
    }

    Ok(())
}

/// Tower [`Layer`] enforcing [`CsrfOriginGuardConfig`].
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardLayer {
    config: Arc<CsrfOriginGuardConfig>,
}

impl CsrfOriginGuardLayer {
    /// Creates a [`CsrfOriginGuardLayer`] from `config`.
    #[must_use]
    pub fn new(config: CsrfOriginGuardConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> Layer<S> for CsrfOriginGuardLayer {
    type Service = CsrfOriginGuardService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CsrfOriginGuardService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// Service produced by [`CsrfOriginGuardLayer`].
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardService<S> {
    inner: S,
    config: Arc<CsrfOriginGuardConfig>,
}

impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for CsrfOriginGuardService<S>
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
        if let Err(err) = verify_origin_and_csrf_with_correlation(
            req.method(),
            req.uri().path(),
            req.headers(),
            &self.config,
            corr,
        ) {
            let response = err.into_response_for_extensions(req.extensions());
            return ResponseFuture::immediate(Ok(response));
        }
        ResponseFuture::boxed(self.inner.call(req))
    }
}

/// Wraps `router` with [`CsrfOriginGuardLayer`].
pub fn with_csrf_origin_guard<S>(router: Router<S>, config: CsrfOriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(CsrfOriginGuardLayer::new(config))
}

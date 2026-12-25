//! HTTP security boundaries: concealed `404` responses, [`SecurityAuditSink`], `__Host-` cookie
//! handling, conflicting-credential rejection, unsafe-method `Origin` allowlists, and (behind the
//! optional `auth` feature) Double-Submit CSRF verification powered by `svrkit-auth`.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use axum::response::Response;
use svrkit_core::ApplicationError;
use tower::{Layer, Service};

use crate::headers::{cookie_value, single_header};
use crate::observation::current_correlation_id;
use crate::response::ApiError;
use svrkit_http::origin::{
    HostCookieAttributes, HostCookieError, OriginCheckError, OriginTlsPolicy,
    OriginValidationError, WebOrigin, build_clear_host_cookie_header, build_host_cookie_header,
    evaluate_origin_allowlist, is_safe_http_method, parse_allowed_origins,
    validate_host_cookie_name,
};

#[cfg(feature = "auth")]
pub use svrkit_auth::{CsrfError, CsrfPolicy, derive_csrf_token, verify_csrf_token};

/// Default CSRF request header name (`x-csrf-token`).
pub const DEFAULT_CSRF_HEADER: &str = "x-csrf-token";

/// Returns a uniform, fail-closed `404 NOT_FOUND` (`Cache-Control: no-store`) error used to
/// conceal resource existence vs authorization failures from untrusted callers.
#[must_use]
pub fn concealed_not_found() -> ApiError {
    ApiError::new(ApplicationError::not_found(
        "NOT_FOUND",
        "Resource not found",
    ))
    .with_no_store()
}

/// Security audit event category recorded by [`SecurityAuditSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecurityAuditKind {
    OriginRejected,
    CsrfRejected,
    ConflictingCredentials,
    InvalidHostCookie,
    Custom(&'static str),
}

/// Structured security audit event emitted on defensive HTTP boundary rejections.
///
/// Never carries raw secrets, tokens, or cookie values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityAuditEvent {
    pub kind: SecurityAuditKind,
    pub method: String,
    pub path: String,
    pub correlation_id: Option<String>,
    pub detail: Cow<'static, str>,
}

/// Pluggable sink receiving defensive HTTP [`SecurityAuditEvent`]s.
pub trait SecurityAuditSink: Send + Sync + 'static {
    /// Records a security boundary event.
    fn record(&self, event: &SecurityAuditEvent);
}

/// No-op [`SecurityAuditSink`] discarding audit events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSecurityAuditSink;

impl SecurityAuditSink for NoopSecurityAuditSink {
    fn record(&self, _event: &SecurityAuditEvent) {}
}

/// [`SecurityAuditSink`] emitting structured `tracing::warn!` events.
#[derive(Debug, Default, Clone, Copy)]
pub struct TracingSecurityAuditSink;

impl SecurityAuditSink for TracingSecurityAuditSink {
    fn record(&self, event: &SecurityAuditEvent) {
        tracing::warn!(
            kind = ?event.kind,
            method = %event.method,
            path = %event.path,
            correlation_id = event.correlation_id.as_deref().unwrap_or(""),
            detail = %event.detail,
            "http security boundary rejection"
        );
    }
}

fn emit_audit(
    sink: Option<&Arc<dyn SecurityAuditSink>>,
    kind: SecurityAuditKind,
    method: &Method,
    path: &str,
    detail: impl Into<Cow<'static, str>>,
) {
    if let Some(sink) = sink {
        sink.record(&SecurityAuditEvent {
            kind,
            method: method.as_str().to_owned(),
            path: path.to_owned(),
            correlation_id: current_correlation_id(),
            detail: detail.into(),
        });
    }
}

/// Extracts a required-prefix `__Host-` cookie value from `headers`, rejecting invalid names,
/// duplicate cookies, or empty values.
pub fn extract_host_cookie(
    headers: &HeaderMap,
    cookie_name: &str,
) -> Result<Option<String>, ApiError> {
    validate_host_cookie_name(cookie_name).map_err(|_| {
        ApiError::new(ApplicationError::bad_request(
            "INVALID_COOKIE",
            "Cookie name must use the __Host- prefix",
        ))
        .with_no_store()
    })?;
    cookie_value(headers, cookie_name).map_err(|_| {
        ApiError::new(ApplicationError::bad_request(
            "INVALID_COOKIE",
            "Invalid or duplicate session cookie",
        ))
        .with_no_store()
    })
}

/// Builds a `Set-Cookie` [`HeaderValue`] enforcing RFC 6265bis `__Host-` invariants (`Secure;
/// Path=/`, no `Domain`).
pub fn set_host_cookie_header(
    cookie_name: &str,
    value: &str,
    attrs: &HostCookieAttributes,
) -> Result<HeaderValue, HostCookieError> {
    let raw = build_host_cookie_header(cookie_name, value, attrs)?;
    HeaderValue::from_str(&raw).map_err(|_| HostCookieError::InvalidValue)
}

/// Builds a `Set-Cookie` [`HeaderValue`] clearing a `__Host-` cookie (`Max-Age=0`).
pub fn clear_host_cookie_header(
    cookie_name: &str,
    attrs: &HostCookieAttributes,
) -> Result<HeaderValue, HostCookieError> {
    let raw = build_clear_host_cookie_header(cookie_name, attrs)?;
    HeaderValue::from_str(&raw).map_err(|_| HostCookieError::InvalidValue)
}

/// Policy defining conflicting browser/API authentication credentials that must be rejected.
#[derive(Debug, Clone, Default)]
pub struct CredentialConflictPolicy {
    /// When `Some`, conflicts trigger when `Authorization` and this specific `__Host-` cookie
    /// appear together. When `None`, any `Cookie` header alongside `Authorization` conflicts.
    pub session_cookie_name: Option<String>,
    /// Additional headers that conflict with `Authorization` or session cookies.
    pub forbidden_headers: Vec<HeaderName>,
}

impl CredentialConflictPolicy {
    /// Rejects requests carrying both `Authorization` and any `Cookie` header.
    #[must_use]
    pub const fn any_cookie_with_authorization() -> Self {
        Self {
            session_cookie_name: None,
            forbidden_headers: Vec::new(),
        }
    }

    /// Rejects requests carrying both `Authorization` and the named `__Host-` session cookie.
    pub fn host_session_cookie(cookie_name: impl Into<String>) -> Result<Self, HostCookieError> {
        let name = cookie_name.into();
        validate_host_cookie_name(&name)?;
        Ok(Self {
            session_cookie_name: Some(name),
            forbidden_headers: Vec::new(),
        })
    }

    /// Adds a forbidden conflicting header name.
    #[must_use]
    pub fn with_forbidden_header(mut self, name: HeaderName) -> Self {
        self.forbidden_headers.push(name);
        self
    }
}

/// Rejects dual/conflicting authentication credentials (such as ambient `Cookie` combined with
/// `Authorization`) with `401 CONFLICTING_CREDENTIALS` (`Cache-Control: no-store`).
pub fn reject_conflicting_credentials(
    headers: &HeaderMap,
    policy: &CredentialConflictPolicy,
) -> Result<(), ApiError> {
    reject_conflicting_credentials_ref(
        headers,
        policy.session_cookie_name.as_deref(),
        &policy.forbidden_headers,
    )
}

fn reject_conflicting_credentials_ref(
    headers: &HeaderMap,
    session_cookie_name: Option<&str>,
    forbidden_headers: &[HeaderName],
) -> Result<(), ApiError> {
    let has_auth = headers.contains_key(header::AUTHORIZATION);
    let has_session_cookie = match session_cookie_name {
        Some(name) => match cookie_value(headers, name) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(_) => {
                return Err(ApiError::new(ApplicationError::unauthenticated(
                    "INVALID_COOKIE",
                    "Invalid or duplicate session cookie",
                ))
                .with_no_store());
            }
        },
        None => headers.contains_key(header::COOKIE),
    };
    let has_forbidden = forbidden_headers
        .iter()
        .any(|name| headers.contains_key(name));

    if (has_auth && has_session_cookie) || ((has_auth || has_session_cookie) && has_forbidden) {
        return Err(ApiError::new(ApplicationError::unauthenticated(
            "CONFLICTING_CREDENTIALS",
            "Conflicting authentication credentials presented",
        ))
        .with_no_store());
    }
    Ok(())
}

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
    )
}

fn verify_unsafe_origin_ref(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    allowed_origins: &[WebOrigin],
    require_origin_on_unsafe: bool,
    audit_sink: Option<&Arc<dyn SecurityAuditSink>>,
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
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: axum::http::Request<ReqBody>) -> Self::Future {
        if let Err(err) =
            verify_unsafe_origin(req.method(), req.uri().path(), req.headers(), &self.config)
        {
            let extensions = req.into_parts().0.extensions;
            return Box::pin(async move { Ok(err.into_response_for_extensions(&extensions)) });
        }
        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

/// Wraps `router` with [`OriginGuardLayer`].
pub fn with_origin_guard<S>(router: Router<S>, config: OriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(OriginGuardLayer::new(config))
}

// ---------- `auth`-gated Double-Submit CSRF + Origin + Cookie Conflict Guard ----------

/// Enforcement mode for [`CsrfOriginGuardConfig`].
#[cfg(feature = "auth")]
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
#[cfg(feature = "auth")]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CsrfGuardConfigError {
    #[error(transparent)]
    Origin(#[from] OriginValidationError),
    #[error(transparent)]
    Cookie(#[from] HostCookieError),
}

/// Configuration for [`CsrfOriginGuardLayer`] combining conflicting-credential rejection,
/// unsafe-method `Origin` allowlisting, `__Host-` session cookie extraction, and `svrkit-auth`
/// Double-Submit CSRF verification.
#[cfg(feature = "auth")]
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

#[cfg(feature = "auth")]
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

#[cfg(feature = "auth")]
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
/// and `svrkit-auth` Double-Submit CSRF token verification.
#[cfg(feature = "auth")]
pub fn verify_origin_and_csrf(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &CsrfOriginGuardConfig,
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
    )?;

    let csrf_header = match single_header(headers, &config.csrf_header_name) {
        Ok(Some(val)) => val,
        Ok(None) | Err(_) => {
            emit_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::CsrfRejected,
                method,
                path,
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
#[cfg(feature = "auth")]
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardLayer {
    config: Arc<CsrfOriginGuardConfig>,
}

#[cfg(feature = "auth")]
impl CsrfOriginGuardLayer {
    /// Creates a [`CsrfOriginGuardLayer`] from `config`.
    #[must_use]
    pub fn new(config: CsrfOriginGuardConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

#[cfg(feature = "auth")]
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
#[cfg(feature = "auth")]
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardService<S> {
    inner: S,
    config: Arc<CsrfOriginGuardConfig>,
}

#[cfg(feature = "auth")]
impl<S, ReqBody> Service<axum::http::Request<ReqBody>> for CsrfOriginGuardService<S>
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
        if let Err(err) =
            verify_origin_and_csrf(req.method(), req.uri().path(), req.headers(), &self.config)
        {
            let extensions = req.into_parts().0.extensions;
            return Box::pin(async move { Ok(err.into_response_for_extensions(&extensions)) });
        }
        let fut = self.inner.call(req);
        Box::pin(fut)
    }
}

/// Wraps `router` with [`CsrfOriginGuardLayer`].
#[cfg(feature = "auth")]
pub fn with_csrf_origin_guard<S>(router: Router<S>, config: CsrfOriginGuardConfig) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(CsrfOriginGuardLayer::new(config))
}

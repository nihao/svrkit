//! Zero-`Box::pin` (`pin_project_lite`) `Origin` allowlist and Double-Submit CSRF guard Tower
//! layers backed by `protocol`'s pure [`WebOrigin`] and constant-time [`CsrfPolicy`].

use std::borrow::Cow;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use crate::protocol::csrf::{CsrfPolicy, verify_csrf_token};
use crate::protocol::origin::{
    HostCookieError, OriginCheckError, OriginTlsPolicy, OriginValidationError, WebOrigin,
    evaluate_origin_allowlist, is_safe_method, parse_allowed_origins, validate_host_cookie_name,
};
use bytes::Bytes;
use http::header::AsHeaderName;
use http::{HeaderMap, HeaderName, Method, Request, Response, header};
use pin_project_lite::pin_project;
use svrkit_core::ApplicationError;
use tower::{Layer, Service};

use crate::layer::context::{RequestContext, render_problem_response};

/// Default CSRF request header name (`x-csrf-token`).
pub const DEFAULT_CSRF_HEADER: &str = "x-csrf-token";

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

/// Emits a structured [`SecurityAuditEvent`] to `sink` if configured.
pub fn emit_security_audit(
    sink: Option<&Arc<dyn SecurityAuditSink>>,
    kind: SecurityAuditKind,
    method: &Method,
    path: &str,
    correlation_id: Option<&str>,
    detail: impl Into<Cow<'static, str>>,
) {
    if let Some(sink) = sink {
        sink.record(&SecurityAuditEvent {
            kind,
            method: method.as_str().to_owned(),
            path: path.to_owned(),
            correlation_id: correlation_id.map(str::to_owned),
            detail: detail.into(),
        });
    }
}

fn single_header_value<K: AsHeaderName>(headers: &HeaderMap, name: K) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(name).iter();
    let first = values
        .next()
        .map(|v| v.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        return Err(());
    }
    Ok(first)
}

fn extract_cookie_value(headers: &HeaderMap, name: &str) -> Result<Option<String>, ()> {
    let mut found: Option<String> = None;
    for header_val in headers.get_all(header::COOKIE) {
        let raw = header_val.to_str().map_err(|_| ())?;
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if found.is_some() || value.is_empty() {
                    return Err(());
                }
                found = Some(value.to_owned());
            }
        }
    }
    Ok(found)
}

fn check_conflicting_credentials(
    headers: &HeaderMap,
    session_cookie_name: Option<&str>,
    forbidden_headers: &[HeaderName],
) -> Result<(), ApplicationError> {
    let has_auth = headers.contains_key(header::AUTHORIZATION);
    let has_session_cookie = match session_cookie_name {
        Some(name) => match extract_cookie_value(headers, name) {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(()) => {
                return Err(ApplicationError::unauthenticated(
                    "INVALID_COOKIE",
                    "Invalid or duplicate session cookie",
                ));
            }
        },
        None => headers.contains_key(header::COOKIE),
    };
    let has_forbidden = forbidden_headers
        .iter()
        .any(|name| headers.contains_key(name));

    if (has_auth && has_session_cookie) || ((has_auth || has_session_cookie) && has_forbidden) {
        return Err(ApplicationError::unauthenticated(
            "CONFLICTING_CREDENTIALS",
            "Conflicting authentication credentials presented",
        ));
    }
    Ok(())
}

/// Configuration for [`OriginGuardLayer`] enforcing `Origin` allowlists on state-changing HTTP
/// methods.
#[derive(Clone)]
pub struct OriginGuardPolicy {
    allowed_origins: Vec<WebOrigin>,
    require_origin_on_unsafe: bool,
    audit_sink: Option<Arc<dyn SecurityAuditSink>>,
}

impl fmt::Debug for OriginGuardPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginGuardPolicy")
            .field("allowed_origins", &self.allowed_origins)
            .field("require_origin_on_unsafe", &self.require_origin_on_unsafe)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl OriginGuardPolicy {
    /// Builds an [`OriginGuardPolicy`] validating all allowed origins against `tls_policy`.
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

/// Evaluates the `Origin` allowlist for unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`, ...).
pub fn verify_unsafe_origin_headers(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &OriginGuardPolicy,
    correlation_id: Option<&str>,
) -> Result<(), ApplicationError> {
    verify_unsafe_origin_inner(
        method,
        path,
        headers,
        &config.allowed_origins,
        config.require_origin_on_unsafe,
        config.audit_sink.as_ref(),
        correlation_id,
    )
}

fn verify_unsafe_origin_inner(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    allowed_origins: &[WebOrigin],
    require_origin_on_unsafe: bool,
    audit_sink: Option<&Arc<dyn SecurityAuditSink>>,
    correlation_id: Option<&str>,
) -> Result<(), ApplicationError> {
    if is_safe_method(method) {
        return Ok(());
    }

    let origin_header = match single_header_value(headers, header::ORIGIN) {
        Ok(val) => val,
        Err(()) => {
            emit_security_audit(
                audit_sink,
                SecurityAuditKind::OriginRejected,
                method,
                path,
                correlation_id,
                "invalid or duplicate Origin header",
            );
            return Err(ApplicationError::forbidden(
                "ORIGIN_NOT_ALLOWED",
                "Origin header is invalid or duplicate",
            ));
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
        emit_security_audit(
            audit_sink,
            SecurityAuditKind::OriginRejected,
            method,
            path,
            correlation_id,
            detail,
        );
        return Err(ApplicationError::forbidden(
            "ORIGIN_NOT_ALLOWED",
            "Request origin is not allowed",
        ));
    }

    Ok(())
}

/// Enforcement mode for [`CsrfOriginGuardPolicy`].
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

/// Error returned when constructing [`CsrfOriginGuardPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CsrfOriginGuardPolicyError {
    #[error(transparent)]
    Origin(#[from] OriginValidationError),
    #[error(transparent)]
    Cookie(#[from] HostCookieError),
}

/// Configuration for [`CsrfOriginGuardLayer`] combining conflicting-credential rejection,
/// unsafe-method [`WebOrigin`] allowlisting, `__Host-` session cookie extraction, and
/// constant-time Double-Submit CSRF verification (`crate::protocol::csrf`).
#[derive(Clone)]
pub struct CsrfOriginGuardPolicy {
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

impl fmt::Debug for CsrfOriginGuardPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CsrfOriginGuardPolicy")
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

impl CsrfOriginGuardPolicy {
    /// Creates a new [`CsrfOriginGuardPolicy`] validating both `allowed_origins` and the
    /// `__Host-` `session_cookie_name`.
    pub fn new<S: AsRef<str>>(
        allowed_origins: &[S],
        tls_policy: OriginTlsPolicy,
        session_cookie_name: impl Into<String>,
        csrf_policy: CsrfPolicy,
    ) -> Result<Self, CsrfOriginGuardPolicyError> {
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
/// and constant-time Double-Submit CSRF verification.
pub fn verify_origin_and_csrf_headers(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    config: &CsrfOriginGuardPolicy,
    correlation_id: Option<&str>,
) -> Result<(), ApplicationError> {
    if config.reject_conflicting_credentials
        && let Err(err) = check_conflicting_credentials(
            headers,
            Some(&config.session_cookie_name),
            &config.forbidden_headers,
        )
    {
        emit_security_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::ConflictingCredentials,
            method,
            path,
            correlation_id,
            "conflicting authentication credentials rejected",
        );
        return Err(err);
    }

    if is_safe_method(method) {
        return Ok(());
    }

    let session_cookie = match extract_cookie_value(headers, &config.session_cookie_name) {
        Ok(val) => val,
        Err(()) => {
            emit_security_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::InvalidHostCookie,
                method,
                path,
                correlation_id,
                "invalid or duplicate __Host- session cookie",
            );
            return Err(ApplicationError::bad_request(
                "INVALID_COOKIE",
                "Invalid or duplicate session cookie",
            ));
        }
    };

    let Some(session_binding) = session_cookie else {
        return match config.mode {
            CsrfEnforcementMode::WhenSessionCookiePresent => Ok(()),
            CsrfEnforcementMode::AlwaysRequireSessionCookie => {
                emit_security_audit(
                    config.audit_sink.as_ref(),
                    SecurityAuditKind::CsrfRejected,
                    method,
                    path,
                    correlation_id,
                    "missing __Host- session cookie for unsafe method",
                );
                Err(ApplicationError::unauthenticated(
                    "UNAUTHENTICATED",
                    "Session cookie is required",
                ))
            }
        };
    };

    verify_unsafe_origin_inner(
        method,
        path,
        headers,
        &config.allowed_origins,
        config.require_origin_on_unsafe,
        config.audit_sink.as_ref(),
        correlation_id,
    )?;

    let csrf_header = match single_header_value(headers, &config.csrf_header_name) {
        Ok(Some(val)) => val,
        Ok(None) | Err(()) => {
            emit_security_audit(
                config.audit_sink.as_ref(),
                SecurityAuditKind::CsrfRejected,
                method,
                path,
                correlation_id,
                "missing or invalid CSRF header",
            );
            return Err(ApplicationError::forbidden(
                "CSRF_INVALID",
                "CSRF token is missing or invalid",
            ));
        }
    };

    if verify_csrf_token(&config.csrf_policy, &session_binding, csrf_header).is_err() {
        emit_security_audit(
            config.audit_sink.as_ref(),
            SecurityAuditKind::CsrfRejected,
            method,
            path,
            correlation_id,
            "CSRF token verification failed",
        );
        return Err(ApplicationError::forbidden(
            "CSRF_INVALID",
            "CSRF token verification failed",
        ));
    }

    Ok(())
}

pin_project! {
    /// Zero-`Box::pin` pass-through / immediate-rejection future shared by [`CsrfOriginGuardService`]
    /// and [`OriginGuardService`].
    #[project = GuardFutureProj]
    pub enum GuardFuture<F, ResBody> {
        Immediate {
            response: Option<Response<ResBody>>,
        },
        PassThrough {
            #[pin]
            inner: F,
        },
    }
}

impl<F, ResBody, E> Future for GuardFuture<F, ResBody>
where
    F: Future<Output = Result<Response<ResBody>, E>>,
{
    type Output = Result<Response<ResBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            GuardFutureProj::Immediate { response } => match response.take() {
                Some(resp) => Poll::Ready(Ok(resp)),
                None => Poll::Pending,
            },
            GuardFutureProj::PassThrough { inner } => inner.poll(cx),
        }
    }
}

/// Zero-`Box::pin` Tower [`Layer`] enforcing [`CsrfOriginGuardPolicy`].
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardLayer {
    config: Arc<CsrfOriginGuardPolicy>,
}

impl CsrfOriginGuardLayer {
    /// Creates a [`CsrfOriginGuardLayer`] from `config`.
    #[must_use]
    pub fn new(config: CsrfOriginGuardPolicy) -> Self {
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

/// Zero-`Box::pin` Tower [`Service`] produced by [`CsrfOriginGuardLayer`].
#[derive(Debug, Clone)]
pub struct CsrfOriginGuardService<S> {
    inner: S,
    config: Arc<CsrfOriginGuardPolicy>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for CsrfOriginGuardService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: From<Bytes>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = GuardFuture<S::Future, ResBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let corr = req
            .extensions()
            .get::<RequestContext>()
            .map(RequestContext::correlation_id);
        if let Err(app_err) = verify_origin_and_csrf_headers(
            req.method(),
            req.uri().path(),
            req.headers(),
            &self.config,
            corr,
        ) {
            let response = render_problem_response(app_err, req.extensions(), true, &[]);
            return GuardFuture::Immediate {
                response: Some(response),
            };
        }
        GuardFuture::PassThrough {
            inner: self.inner.call(req),
        }
    }
}

/// Zero-`Box::pin` Tower [`Layer`] enforcing [`OriginGuardPolicy`] on unsafe HTTP methods.
#[derive(Debug, Clone)]
pub struct OriginGuardLayer {
    config: Arc<OriginGuardPolicy>,
}

impl OriginGuardLayer {
    /// Creates an [`OriginGuardLayer`] from `config`.
    #[must_use]
    pub fn new(config: OriginGuardPolicy) -> Self {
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

/// Zero-`Box::pin` Tower [`Service`] produced by [`OriginGuardLayer`].
#[derive(Debug, Clone)]
pub struct OriginGuardService<S> {
    inner: S,
    config: Arc<OriginGuardPolicy>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for OriginGuardService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>>,
    ResBody: From<Bytes>,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = GuardFuture<S::Future, ResBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let corr = req
            .extensions()
            .get::<RequestContext>()
            .map(RequestContext::correlation_id);
        if let Err(app_err) = verify_unsafe_origin_headers(
            req.method(),
            req.uri().path(),
            req.headers(),
            &self.config,
            corr,
        ) {
            let response = render_problem_response(app_err, req.extensions(), true, &[]);
            return GuardFuture::Immediate {
                response: Some(response),
            };
        }
        GuardFuture::PassThrough {
            inner: self.inner.call(req),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::Mutex;

    use crate::protocol::csrf::derive_csrf_token;
    use http::StatusCode;
    use http_body_util::Full;
    use tower::{ServiceBuilder, ServiceExt as _};

    use super::*;

    #[derive(Default)]
    struct CaptureAudit(Mutex<Vec<SecurityAuditEvent>>);
    impl SecurityAuditSink for CaptureAudit {
        fn record(&self, event: &SecurityAuditEvent) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(event.clone());
            }
        }
    }

    #[tokio::test]
    async fn csrf_origin_guard_enforces_state_changing_methods_and_passes_safe_methods()
    -> Result<(), Box<dyn std::error::Error>> {
        let audit = Arc::new(CaptureAudit::default());
        let policy = CsrfPolicy::hmac_sha256("tower:csrf:v1", vec![0x55_u8; 32])?;
        let cfg = CsrfOriginGuardPolicy::new(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
            "__Host-sid",
            policy.clone(),
        )?
        .with_audit_sink(Arc::clone(&audit) as Arc<dyn SecurityAuditSink>);

        let svc = ServiceBuilder::new()
            .layer(CsrfOriginGuardLayer::new(cfg))
            .service_fn(|_req: Request<Full<Bytes>>| async {
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            });

        // Safe GET passes without Origin or CSRF headers.
        let get_ok = svc
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/items")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(get_ok.status(), StatusCode::OK);

        // Unsafe POST/PUT/PATCH/DELETE with disallowed origin rejected with 403.
        let token = derive_csrf_token(&policy, "sess-123")?;
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let bad_origin = svc
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("/items")
                        .header(header::ORIGIN, "https://evil.example.com")
                        .header(header::COOKIE, "__Host-sid=sess-123")
                        .header(DEFAULT_CSRF_HEADER, &token)
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

            // Bad CSRF token rejected with 403.
            let bad_token = svc
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri("/items")
                        .header(header::ORIGIN, "https://app.example.com")
                        .header(header::COOKIE, "__Host-sid=sess-123")
                        .header(DEFAULT_CSRF_HEADER, "wrong-token")
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(bad_token.status(), StatusCode::FORBIDDEN);

            // Valid Origin + valid constant-time Double-Submit CSRF passes!
            let ok = svc
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri("/items")
                        .header(header::ORIGIN, "https://app.example.com")
                        .header(header::COOKIE, "__Host-sid=sess-123")
                        .header(DEFAULT_CSRF_HEADER, &token)
                        .body(Full::new(Bytes::new()))?,
                )
                .await?;
            assert_eq!(ok.status(), StatusCode::OK);
        }

        let events = audit.0.lock().map_err(|_| "lock poisoned")?.clone();
        assert_eq!(events.len(), 8);
        Ok(())
    }
}

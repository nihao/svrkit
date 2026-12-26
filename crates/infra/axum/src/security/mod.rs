//! HTTP security boundaries: concealed `404` responses, [`SecurityAuditSink`], `__Host-` cookie
//! handling, conflicting-credential rejection, unsafe-method `Origin` allowlists, CORS policy
//! builders ([`cors`]), and (behind the optional `auth` feature) Double-Submit CSRF verification
//! powered by `svrkit-auth`.

mod cookie;
pub mod cors;
#[cfg(feature = "auth")]
mod csrf;
mod origin;

use std::borrow::Cow;
use std::sync::Arc;

use axum::http::Method;
use svrkit_core::ApplicationError;

use crate::observation::current_correlation_id;
use crate::response::ApiError;

pub use cookie::{
    CredentialConflictPolicy, clear_host_cookie_header, extract_host_cookie,
    reject_conflicting_credentials, set_host_cookie_header,
};
pub use cors::{CorsConfigError, CorsPolicy};
#[cfg(feature = "auth")]
pub use csrf::{
    CsrfEnforcementMode, CsrfError, CsrfGuardConfigError, CsrfOriginGuardConfig,
    CsrfOriginGuardLayer, CsrfOriginGuardService, CsrfPolicy, derive_csrf_token, verify_csrf_token,
    verify_origin_and_csrf, with_csrf_origin_guard,
};
pub use origin::{
    OriginGuardConfig, OriginGuardLayer, OriginGuardService, verify_unsafe_origin,
    with_origin_guard,
};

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

pub(super) fn emit_audit(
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

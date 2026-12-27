//! Defensive HTTP security boundary helpers and pluggable [`SecurityAuditSink`] (re-exported
//! from [`svrkit_tower`]).

use svrkit_core::ApplicationError;
pub use svrkit_tower::{
    DEFAULT_CSRF_HEADER, NoopSecurityAuditSink, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, TracingSecurityAuditSink,
};

use crate::response::ApiError;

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

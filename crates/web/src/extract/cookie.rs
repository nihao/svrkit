//! `__Host-` cookie extraction/formatting and conflicting-credential rejection.

use crate::protocol::origin::{
    HostCookieAttributes, HostCookieError, build_clear_host_cookie_header,
    build_host_cookie_header, validate_host_cookie_name,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use svrkit_core::ApplicationError;

use crate::extract::headers::cookie_value;
use crate::response::ApiError;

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
    session_cookie_name: Option<String>,
    forbidden_headers: Vec<HeaderName>,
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

    /// Returns the configured `__Host-` session cookie name, or `None` when any `Cookie` header
    /// conflicts with `Authorization`.
    #[must_use]
    pub fn session_cookie_name(&self) -> Option<&str> {
        self.session_cookie_name.as_deref()
    }

    /// Returns additional headers configured as conflicting with `Authorization` or session
    /// cookies.
    #[must_use]
    pub fn forbidden_headers(&self) -> &[HeaderName] {
        &self.forbidden_headers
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

pub(super) fn reject_conflicting_credentials_ref(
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

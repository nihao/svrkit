//! Pure HTTP safe-method, Origin allowlist evaluation, and `__Host-` Set-Cookie formatting rules.

use thiserror::Error;

pub use svrkit_core::origin::{
    OriginTlsPolicy, OriginValidationError, PureOrigin, parse_allowed_origins,
    validate_allowed_origins,
};

/// Maximum cookie name length enforced for `__Host-` cookies.
pub const MAX_HOST_COOKIE_NAME_LEN: usize = 128;

/// Prefix mandated by RFC 6265bis for host-only, secure, root-path cookies.
pub const HOST_COOKIE_PREFIX: &str = "__Host-";

/// Pure error returned by [`evaluate_origin_allowlist`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OriginCheckError {
    #[error("Origin header is required for state-changing requests")]
    MissingOrigin,
    #[error("Origin header is malformed")]
    MalformedOrigin,
    #[error("Origin header is not in the configured allowlist")]
    OriginNotAllowed,
}

/// Returns `true` for RFC 9110 §9.2.1 safe HTTP methods (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
#[must_use]
pub fn is_safe_http_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("TRACE")
}

/// Evaluates an incoming `Origin` header value against a pre-validated list of [`PureOrigin`]s.
///
/// Rejects `"null"`, paths, userinfo, non-HTTP(S) schemes, and origins outside `allowed`.
pub fn evaluate_origin_allowlist(
    origin_header: Option<&str>,
    allowed: &[PureOrigin],
    require_origin: bool,
) -> Result<(), OriginCheckError> {
    let Some(raw) = origin_header else {
        return if require_origin {
            Err(OriginCheckError::MissingOrigin)
        } else {
            Ok(())
        };
    };

    let parsed = PureOrigin::parse_any(raw).map_err(|_| OriginCheckError::MalformedOrigin)?;
    if allowed
        .iter()
        .any(|allowed_origin| allowed_origin == &parsed)
    {
        Ok(())
    } else {
        Err(OriginCheckError::OriginNotAllowed)
    }
}

/// Cookie `SameSite` attribute for `__Host-` cookies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SameSite {
    Strict,
    #[default]
    Lax,
    None,
}

impl SameSite {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// Attributes for formatting an RFC 6265bis `__Host-` `Set-Cookie` header.
///
/// Always emits `Secure` and `Path=/`, and never emits `Domain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostCookieAttributes {
    pub http_only: bool,
    pub same_site: SameSite,
    pub max_age_secs: Option<i64>,
}

impl Default for HostCookieAttributes {
    fn default() -> Self {
        Self {
            http_only: true,
            same_site: SameSite::Lax,
            max_age_secs: None,
        }
    }
}

impl HostCookieAttributes {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            http_only: true,
            same_site: SameSite::Lax,
            max_age_secs: None,
        }
    }

    #[must_use]
    pub const fn with_http_only(mut self, http_only: bool) -> Self {
        self.http_only = http_only;
        self
    }

    #[must_use]
    pub const fn with_same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    #[must_use]
    pub const fn with_max_age_secs(mut self, max_age_secs: i64) -> Self {
        self.max_age_secs = Some(max_age_secs);
        self
    }
}

/// Validation errors returned when checking or formatting a `__Host-` cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum HostCookieError {
    #[error("cookie name must start with `__Host-` and contain valid token characters")]
    InvalidName,
    #[error("cookie value contains forbidden characters")]
    InvalidValue,
}

/// Validates that `name` starts with `__Host-`, has a non-empty suffix, is within
/// [`MAX_HOST_COOKIE_NAME_LEN`], and uses only RFC 9110 `tchar` token characters.
pub fn validate_host_cookie_name(name: &str) -> Result<(), HostCookieError> {
    let Some(suffix) = name.strip_prefix(HOST_COOKIE_PREFIX) else {
        return Err(HostCookieError::InvalidName);
    };
    if suffix.is_empty()
        || name.len() > MAX_HOST_COOKIE_NAME_LEN
        || !name.bytes().all(is_http_tchar)
    {
        return Err(HostCookieError::InvalidName);
    }
    Ok(())
}

/// Formats a `Set-Cookie` header value strictly obeying RFC 6265bis `__Host-` invariants
/// (`Secure; Path=/`, no `Domain`).
pub fn build_host_cookie_header(
    name: &str,
    value: &str,
    attrs: &HostCookieAttributes,
) -> Result<String, HostCookieError> {
    validate_host_cookie_name(name)?;
    if !is_valid_cookie_value(value) {
        return Err(HostCookieError::InvalidValue);
    }

    let mut out = format!("{name}={value}; Path=/; Secure");
    if attrs.http_only {
        out.push_str("; HttpOnly");
    }
    out.push_str("; SameSite=");
    out.push_str(attrs.same_site.as_str());
    if let Some(max_age) = attrs.max_age_secs {
        out.push_str("; Max-Age=");
        out.push_str(&max_age.max(0).to_string());
    }
    Ok(out)
}

/// Formats a `Set-Cookie` header that clears a `__Host-` cookie (`Max-Age=0`).
pub fn build_clear_host_cookie_header(
    name: &str,
    attrs: &HostCookieAttributes,
) -> Result<String, HostCookieError> {
    let clear_attrs = HostCookieAttributes {
        max_age_secs: Some(0),
        ..*attrs
    };
    build_host_cookie_header(name, "", &clear_attrs)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_cookie_value(value: &str) -> bool {
    value.bytes().all(|b| {
        b == 0x21
            || (0x23..=0x2b).contains(&b)
            || (0x2d..=0x3a).contains(&b)
            || (0x3c..=0x5b).contains(&b)
            || (0x5d..=0x7e).contains(&b)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_methods_and_origin_allowlist_evaluation() {
        for m in ["GET", "HEAD", "OPTIONS", "TRACE", "get"] {
            assert!(is_safe_http_method(m));
        }
        for m in ["POST", "PUT", "PATCH", "DELETE"] {
            assert!(!is_safe_http_method(m));
        }

        let allowed = parse_allowed_origins(
            &["https://app.example.com", "https://admin.example.com:8443"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();

        assert_eq!(
            evaluate_origin_allowlist(Some("HTTPS://App.Example.COM"), &allowed, true),
            Ok(())
        );
        assert_eq!(
            evaluate_origin_allowlist(None, &allowed, true),
            Err(OriginCheckError::MissingOrigin)
        );
        assert_eq!(evaluate_origin_allowlist(None, &allowed, false), Ok(()));
        assert_eq!(
            evaluate_origin_allowlist(Some("null"), &allowed, true),
            Err(OriginCheckError::MalformedOrigin)
        );
        assert_eq!(
            evaluate_origin_allowlist(Some("https://evil.example.com"), &allowed, true),
            Err(OriginCheckError::OriginNotAllowed)
        );
    }

    #[test]
    fn host_cookie_builder_enforces_rfc6265bis_invariants() {
        let attrs = HostCookieAttributes::new()
            .with_same_site(SameSite::Strict)
            .with_max_age_secs(3600);
        let header = build_host_cookie_header("__Host-session", "abc_123-XYZ", &attrs).unwrap();
        assert_eq!(
            header,
            "__Host-session=abc_123-XYZ; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600"
        );
        assert!(!header.contains("Domain="));

        let cleared = build_clear_host_cookie_header("__Host-session", &attrs).unwrap();
        assert_eq!(
            cleared,
            "__Host-session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
        );

        assert_eq!(
            validate_host_cookie_name("session"),
            Err(HostCookieError::InvalidName)
        );
        assert_eq!(
            validate_host_cookie_name("__Host-"),
            Err(HostCookieError::InvalidName)
        );
        assert_eq!(
            build_host_cookie_header("__Host-sid", "bad;value", &attrs),
            Err(HostCookieError::InvalidValue)
        );
    }
}

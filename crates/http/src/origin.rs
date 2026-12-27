//! Strict pure browser origin (`scheme://host[:port]`) parsing, TLS policy validation,
//! safe HTTP method checks, Origin allowlist evaluation, and RFC 6265bis `__Host-` cookie
//! formatting rules.
//!
//! Uses only `core::net` address parsers with zero I/O, Tokio, or Axum dependencies.

use core::fmt::{self, Write as _};
use core::net::{Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Maximum cookie name length enforced for `__Host-` cookies.
pub const MAX_HOST_COOKIE_NAME_LEN: usize = 128;

/// Prefix mandated by RFC 6265bis for host-only, secure, root-path cookies.
pub const HOST_COOKIE_PREFIX: &str = "__Host-";

/// TLS requirement for allowed CORS / browser origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginTlsPolicy {
    RequireHttps,
    AllowHttp,
}

/// Errors returned by [`WebOrigin::parse`] and [`validate_allowed_origins`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OriginValidationError {
    #[error("allowed origin list cannot be empty")]
    Empty,
    #[error("invalid origin URL `{origin}`")]
    InvalidUrl { origin: String },
    #[error("origin `{origin}` must not contain path, query, fragment, or userinfo")]
    NotPureOrigin { origin: String },
    #[error("production origin `{origin}` must use https://")]
    InsecureProductionOrigin { origin: String },
}

/// Validated pure browser origin strictly matching `scheme://host[:port]` (`http` or `https`).
///
/// Rejects paths (including trailing `/`), userinfo (`user@`), query strings (`?`), fragments
/// (`#`), empty hosts, invalid ports, invalid IP literals, and non-visible ASCII bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WebOrigin {
    raw: String,
    is_https: bool,
    host_start: usize,
    host_end: usize,
    port: Option<u16>,
}

impl WebOrigin {
    /// Parses `origin` enforcing `tls_policy`.
    pub fn parse(origin: &str, tls_policy: OriginTlsPolicy) -> Result<Self, OriginValidationError> {
        if origin.is_empty() || !origin.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        }

        let Some((scheme, rest)) = origin.split_once("://") else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        let is_https = if scheme.eq_ignore_ascii_case("https") {
            true
        } else if scheme.eq_ignore_ascii_case("http") {
            false
        } else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        if rest.is_empty() {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        }

        let (authority, suffix) = match rest.find(['/', '?', '#']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        let (has_userinfo, host_port) = match authority.rsplit_once('@') {
            Some((_, hp)) => (true, hp),
            None => (false, authority),
        };

        let Some((host, port)) = parse_host_port(host_port) else {
            return Err(OriginValidationError::InvalidUrl {
                origin: origin.to_owned(),
            });
        };

        if has_userinfo || !suffix.is_empty() {
            return Err(OriginValidationError::NotPureOrigin {
                origin: origin.to_owned(),
            });
        }

        if matches!(tls_policy, OriginTlsPolicy::RequireHttps) && !is_https {
            return Err(OriginValidationError::InsecureProductionOrigin {
                origin: origin.to_owned(),
            });
        }

        let scheme_canonical = if is_https { "https" } else { "http" };
        let normalized_port = match (is_https, port) {
            (true, Some(443)) | (false, Some(80)) => None,
            (_, other) => other,
        };
        let host_canonical = host.to_ascii_lowercase();
        let host_start = scheme_canonical.len() + 3;
        let host_end = host_start + host_canonical.len();
        let mut raw = String::with_capacity(origin.len());
        raw.push_str(scheme_canonical);
        raw.push_str("://");
        raw.push_str(&host_canonical);
        if let Some(p) = normalized_port {
            raw.push(':');
            raw.push_str(&p.to_string());
        }

        Ok(Self {
            raw,
            is_https,
            host_start,
            host_end,
            port: normalized_port,
        })
    }

    /// Parses either `http://` or `https://` pure origin (`OriginTlsPolicy::AllowHttp`).
    pub fn parse_any(origin: &str) -> Result<Self, OriginValidationError> {
        Self::parse(origin, OriginTlsPolicy::AllowHttp)
    }

    /// Returns the canonical lowercase origin string (`scheme://host[:port]`).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns `"https"` or `"http"`.
    #[must_use]
    pub const fn scheme(&self) -> &'static str {
        if self.is_https { "https" } else { "http" }
    }

    /// Returns `true` when the origin uses `https://`.
    #[must_use]
    pub const fn is_https(&self) -> bool {
        self.is_https
    }

    /// Returns the normalized host portion (bracketed for IPv6 literals, e.g. `"[::1]"`).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.raw[self.host_start..self.host_end]
    }

    /// Returns the explicit port if present.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Consumes the origin and returns the canonical `String`.
    #[must_use]
    pub fn into_inner(self) -> String {
        self.raw
    }
}

impl fmt::Display for WebOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl AsRef<str> for WebOrigin {
    fn as_ref(&self) -> &str {
        &self.raw
    }
}

impl FromStr for WebOrigin {
    type Err = OriginValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_any(s)
    }
}

impl TryFrom<&str> for WebOrigin {
    type Error = OriginValidationError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse_any(value)
    }
}

impl TryFrom<String> for WebOrigin {
    type Error = OriginValidationError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse_any(&value)
    }
}

impl Serialize for WebOrigin {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for WebOrigin {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_any(&raw).map_err(serde::de::Error::custom)
    }
}

/// Strictly parses a non-empty list of pure browser origins under `tls_policy`.
pub fn parse_allowed_origins<S: AsRef<str>>(
    origins: &[S],
    tls_policy: OriginTlsPolicy,
) -> Result<Vec<WebOrigin>, OriginValidationError> {
    if origins.is_empty() {
        return Err(OriginValidationError::Empty);
    }
    let mut parsed = Vec::with_capacity(origins.len());
    for origin in origins {
        parsed.push(WebOrigin::parse(origin.as_ref(), tls_policy)?);
    }
    Ok(parsed)
}

/// Strictly validates a non-empty list of pure browser origins (`scheme://host[:port]`).
pub fn validate_allowed_origins(
    origins: &[String],
    tls_policy: OriginTlsPolicy,
) -> Result<(), OriginValidationError> {
    parse_allowed_origins(origins, tls_policy).map(|_| ())
}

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
/// Returns `true` when `method` is an RFC 9110 §9.2.1 safe HTTP method (`GET`, `HEAD`, `OPTIONS`, `TRACE`).
#[must_use]
pub fn is_safe_method(method: &http::Method) -> bool {
    matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::TRACE
    )
}

#[must_use]
pub fn is_safe_http_method(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
        || method.eq_ignore_ascii_case("TRACE")
}

/// Evaluates an incoming `Origin` header value against a pre-validated list of [`WebOrigin`]s.
///
/// Rejects `"null"`, paths, userinfo, non-HTTP(S) schemes, and origins outside `allowed`.
pub fn evaluate_origin_allowlist(
    origin_header: Option<&str>,
    allowed: &[WebOrigin],
    require_origin: bool,
) -> Result<(), OriginCheckError> {
    let Some(raw) = origin_header else {
        return if require_origin {
            Err(OriginCheckError::MissingOrigin)
        } else {
            Ok(())
        };
    };

    let parsed = WebOrigin::parse_any(raw).map_err(|_| OriginCheckError::MalformedOrigin)?;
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
        let _ = write!(&mut out, "; Max-Age={}", max_age.max(0));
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

/// Parses an RFC 9110 `host[:port]` authority (hostname, IPv4, or bracketed IPv6) rejecting port 0.
#[must_use]
pub fn parse_host_port(host_port: &str) -> Option<(&str, Option<u16>)> {
    if host_port.is_empty() {
        return None;
    }

    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6_str, remainder) = after_open.split_once(']')?;
        if ipv6_str.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        let bracketed_host = host_port.get(..ipv6_str.len() + 2)?;
        let port = match remainder {
            "" => None,
            _ => Some(parse_port(remainder.strip_prefix(':')?)?),
        };
        return Some((bracketed_host, port));
    }

    let (host, port_opt) = match host_port.split_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (host_port, None),
    };

    if !is_valid_host(host) {
        return None;
    }

    Some((host, port_opt))
}

fn parse_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

/// Validates an unbracketed hostname or IPv4 address (rejecting all-numeric DNS labels).
#[must_use]
pub fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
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
    fn pure_origin_parses_canonical_origins_and_extracts_parts() {
        let o1 = WebOrigin::parse(
            "HTTPS://App.Example.COM:8443",
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(o1.as_str(), "https://app.example.com:8443");
        assert_eq!(o1.scheme(), "https");
        assert!(o1.is_https());
        assert_eq!(o1.host(), "app.example.com");
        assert_eq!(o1.port(), Some(8443));

        let o2 =
            WebOrigin::parse("https://[2001:DB8::1]:8443", OriginTlsPolicy::RequireHttps).unwrap();
        assert_eq!(o2.host(), "[2001:db8::1]");
        assert_eq!(o2.port(), Some(8443));

        let o3: WebOrigin = "http://127.0.0.1:3000".parse().unwrap();
        assert!(!o3.is_https());
        assert_eq!(o3.host(), "127.0.0.1");
        assert_eq!(o3.port(), Some(3000));

        let parsed = parse_allowed_origins(
            &["https://a.example.com", "https://[::1]:8443"],
            OriginTlsPolicy::RequireHttps,
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);

        // Round-trip serde validates on deserialize.
        let json = serde_json::to_string(&o1).unwrap();
        assert_eq!(json, r#""https://app.example.com:8443""#);
        assert_eq!(serde_json::from_str::<WebOrigin>(&json).unwrap(), o1);
        assert!(serde_json::from_str::<WebOrigin>(r#""https://example.com/path""#).is_err());
    }

    #[test]
    fn validate_allowed_origins_matches_strict_matrix() {
        assert_eq!(
            validate_allowed_origins(&[], OriginTlsPolicy::RequireHttps),
            Err(OriginValidationError::Empty)
        );

        assert!(
            validate_allowed_origins(
                &[
                    "https://app.example.com".into(),
                    "https://app.example.com:8443".into(),
                    "https://127.0.0.1:8443".into(),
                    "https://[::1]:8443".into(),
                    "https://[::1]".into(),
                ],
                OriginTlsPolicy::RequireHttps,
            )
            .is_ok()
        );

        assert!(
            validate_allowed_origins(
                &[
                    "http://localhost:3000".into(),
                    "http://127.0.0.1:5173".into(),
                ],
                OriginTlsPolicy::AllowHttp,
            )
            .is_ok()
        );

        assert_eq!(
            validate_allowed_origins(
                &["http://app.example.com".into()],
                OriginTlsPolicy::RequireHttps,
            ),
            Err(OriginValidationError::InsecureProductionOrigin {
                origin: "http://app.example.com".into(),
            })
        );

        for not_pure in [
            "https://@example.com",
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://example.com/",
            "https://example.com/api",
            "https://example.com?a=1",
            "https://example.com#frag",
        ] {
            assert_eq!(
                WebOrigin::parse(not_pure, OriginTlsPolicy::RequireHttps),
                Err(OriginValidationError::NotPureOrigin {
                    origin: not_pure.into(),
                }),
                "expected NotPureOrigin for {not_pure}"
            );
        }

        for invalid in [
            "",
            "not-a-url",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://user:pass@",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:80:80",
            "https://bad host.example.com",
            "https://[not-ipv6]",
            "https://::1",
            "https://999.999.999.999",
            "https://-leading-dash.example.com",
            "https://trailing-dash-.example.com",
            "https://example..com",
            "https://example.com.",
            "https://example.com\\path",
            " https://example.com",
            "https://example.com ",
        ] {
            assert_eq!(
                WebOrigin::parse(invalid, OriginTlsPolicy::AllowHttp),
                Err(OriginValidationError::InvalidUrl {
                    origin: invalid.into(),
                }),
                "expected InvalidUrl for {invalid}"
            );
        }
    }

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
            evaluate_origin_allowlist(Some("https://app.example.com:443"), &allowed, true),
            Ok(())
        );
        let default_https =
            WebOrigin::parse("https://app.example.com:443", OriginTlsPolicy::RequireHttps).unwrap();
        assert_eq!(default_https.as_str(), "https://app.example.com");
        assert_eq!(default_https.port(), None);

        let default_http =
            WebOrigin::parse("http://app.example.com:80", OriginTlsPolicy::AllowHttp).unwrap();
        assert_eq!(default_http.as_str(), "http://app.example.com");
        assert_eq!(default_http.port(), None);

        let non_default_https =
            WebOrigin::parse("https://app.example.com:80", OriginTlsPolicy::RequireHttps).unwrap();
        assert_eq!(non_default_https.as_str(), "https://app.example.com:80");
        assert_eq!(non_default_https.port(), Some(80));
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

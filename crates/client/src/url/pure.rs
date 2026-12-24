//! Strict syntactic HTTP/HTTPS base URL parser backed by the [`url`] crate.
//!
//! # Security Boundary
//!
//! [`parse_clean_url`] enforces **syntactic URL hygiene only** (strict `http`/`https` scheme,
//! non-empty host, no userinfo, no query string, no fragment, and no ambiguous or traversal path
//! forms). It is **not** outbound authorization and **does not by itself prevent SSRF**: it does
//! not block loopback/private/link-local IP literals, perform DNS resolution, prevent DNS
//! rebinding, or enforce host/CIDR allowlists. Outbound authorization must be enforced separately
//! at the application or network egress layer.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

/// Errors returned by [`parse_clean_url`] and [`CleanUrl::join_path`].
///
/// Error variants intentionally omit raw URL inputs so embedded credentials or sensitive query
/// parameters are never echoed in logs or `Display`/`Debug` output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CleanUrlError {
    #[error("URL is empty")]
    Empty,
    #[error("URL contains control, whitespace, or non-ASCII characters")]
    InvalidCharacters,
    #[error("URL must use an explicit http:// or https:// scheme")]
    UnsupportedScheme,
    #[error("URL failed syntactic parsing")]
    ParseFailed,
    #[error("URL host is missing or empty")]
    MissingHost,
    #[error("URL port is invalid")]
    InvalidPort,
    #[error("URL must not contain userinfo")]
    UserinfoForbidden,
    #[error("URL must not contain a query string")]
    QueryForbidden,
    #[error("URL must not contain a fragment")]
    FragmentForbidden,
    #[error("URL path is ambiguous or contains forbidden segments")]
    AmbiguousPath,
}

/// Syntactically validated HTTP/HTTPS base or endpoint URL with no userinfo, query, fragment,
/// empty host, or ambiguous path segments.
///
/// Canonicalized without a trailing `/` (e.g. `https://api.example.com` or
/// `https://api.example.com/v1`).
///
/// # Security Boundary
///
/// A [`CleanUrl`] guarantees syntactic hygiene only. It is **not** an outbound authorization token
/// and is **not** sufficient on its own to prevent SSRF.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CleanUrl {
    canonical: String,
    parsed: Url,
}

impl fmt::Debug for CleanUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CleanUrl").field(&self.canonical).finish()
    }
}

impl fmt::Display for CleanUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl AsRef<str> for CleanUrl {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

impl FromStr for CleanUrl {
    type Err = CleanUrlError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_clean_url(s)
    }
}

impl Serialize for CleanUrl {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.canonical)
    }
}

impl<'de> Deserialize<'de> for CleanUrl {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        parse_clean_url(&raw).map_err(serde::de::Error::custom)
    }
}

impl CleanUrl {
    /// Parses a clean HTTP/HTTPS base URL.
    pub fn parse(raw: &str) -> Result<Self, CleanUrlError> {
        parse_clean_url(raw)
    }

    /// Returns the canonical URL string without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// Returns `"http"` or `"https"`.
    #[must_use]
    pub fn scheme(&self) -> &str {
        self.parsed.scheme()
    }

    /// Returns `true` if the scheme is `https`.
    #[must_use]
    pub fn is_https(&self) -> bool {
        self.parsed.scheme() == "https"
    }

    /// Returns the normalized host string (IPv6 literals include brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        self.parsed.host_str().unwrap_or("")
    }

    /// Returns the explicit port if one was specified.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        self.parsed.port()
    }

    /// Returns the explicit port or default port (`80` for HTTP, `443` for HTTPS).
    #[must_use]
    pub fn port_or_known_default(&self) -> u16 {
        self.parsed
            .port_or_known_default()
            .unwrap_or(if self.is_https() { 443 } else { 80 })
    }

    /// Returns the canonical path without a trailing slash (`""` for root).
    #[must_use]
    pub fn path(&self) -> &str {
        let path = self.parsed.path();
        if path == "/" { "" } else { path }
    }

    /// Returns the underlying parsed [`url::Url`].
    #[must_use]
    pub const fn as_url(&self) -> &Url {
        &self.parsed
    }

    /// Safely appends a clean relative or leading-slash path (e.g. `"/chat/completions"`) and
    /// re-validates the resulting URL.
    pub fn join_path(&self, suffix: &str) -> Result<Self, CleanUrlError> {
        if suffix.is_empty() {
            return Ok(self.clone());
        }
        if !suffix.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(CleanUrlError::InvalidCharacters);
        }
        if suffix.contains('?') {
            return Err(CleanUrlError::QueryForbidden);
        }
        if suffix.contains('#') {
            return Err(CleanUrlError::FragmentForbidden);
        }
        if suffix.contains('\\') {
            return Err(CleanUrlError::AmbiguousPath);
        }
        let normalized_suffix = if suffix.starts_with('/') {
            suffix.to_owned()
        } else {
            format!("/{suffix}")
        };
        validate_raw_path(&normalized_suffix)?;
        let combined = format!("{}{}", self.canonical, normalized_suffix);
        parse_clean_url(&combined)
    }

    /// Builds a [`url::Url`] with explicit query parameters attached without mutating this clean
    /// base URL.
    pub fn with_query_pairs(&self, pairs: &[(String, String)]) -> Url {
        let mut url = self.parsed.clone();
        if !pairs.is_empty() {
            let mut serializer = url.query_pairs_mut();
            for (k, v) in pairs {
                serializer.append_pair(k, v);
            }
        }
        url
    }
}

/// Strictly parses and canonicalizes an `http://` or `https://` base URL using the [`url`] crate.
///
/// Rejects:
/// - empty strings, whitespace, control characters, non-ASCII characters, and backslashes (`\`),
/// - schemes other than explicit `http://` or `https://`,
/// - missing or empty hosts, port `0`, or empty port markers (`host:`),
/// - userinfo (`user@`, `user:pass@`, `@host`),
/// - query strings (`?`) and fragments (`#`),
/// - ambiguous paths (dot segments `.`/`..`, empty segments `//`, percent-encoded traversal or
///   delimiters such as `%2e`, `%2f`, `%5c`, `%3f`, `%23`, `%00`, or malformed `%` escapes).
///
/// # Security Boundary
///
/// This function performs syntactic base-URL validation only. It is **not** outbound authorization
/// and **does not** by itself prevent SSRF (for example, it allows `http://127.0.0.1` for local
/// tests and does not perform DNS or IP-range policy checks).
///
/// # Examples
///
/// ```
/// use svrkit_client::{CleanUrlError, parse_clean_url};
///
/// let base = parse_clean_url("HTTPS://Api.Example.COM/v1/").unwrap();
/// assert_eq!(base.as_str(), "https://api.example.com/v1");
/// assert_eq!(
///     base.join_path("/chat/completions").unwrap().as_str(),
///     "https://api.example.com/v1/chat/completions"
/// );
/// assert_eq!(
///     parse_clean_url("https://user:pass@api.example.com/v1"),
///     Err(CleanUrlError::UserinfoForbidden)
/// );
/// assert_eq!(
///     parse_clean_url("https://api.example.com/v1/../admin"),
///     Err(CleanUrlError::AmbiguousPath)
/// );
/// ```
pub fn parse_clean_url(raw: &str) -> Result<CleanUrl, CleanUrlError> {
    if raw.is_empty() {
        return Err(CleanUrlError::Empty);
    }
    if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(CleanUrlError::InvalidCharacters);
    }
    if raw.contains('\\') {
        return Err(CleanUrlError::AmbiguousPath);
    }

    let rest = strip_http_scheme_prefix(raw).ok_or(CleanUrlError::UnsupportedScheme)?;
    if rest.is_empty() {
        return Err(CleanUrlError::MissingHost);
    }

    if raw.contains('?') {
        return Err(CleanUrlError::QueryForbidden);
    }
    if raw.contains('#') {
        return Err(CleanUrlError::FragmentForbidden);
    }

    let (raw_authority, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if raw_authority.contains('@') {
        return Err(CleanUrlError::UserinfoForbidden);
    }
    if raw_authority.is_empty() {
        return Err(CleanUrlError::MissingHost);
    }
    if raw_authority.ends_with(':') {
        return Err(CleanUrlError::InvalidPort);
    }

    validate_raw_path(raw_path)?;

    let mut parsed = Url::parse(raw).map_err(|_| CleanUrlError::ParseFailed)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(CleanUrlError::UnsupportedScheme);
    }
    if parsed.cannot_be_a_base() {
        return Err(CleanUrlError::ParseFailed);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CleanUrlError::UserinfoForbidden);
    }
    if parsed.query().is_some() {
        return Err(CleanUrlError::QueryForbidden);
    }
    if parsed.fragment().is_some() {
        return Err(CleanUrlError::FragmentForbidden);
    }
    if !parsed.has_host() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(CleanUrlError::MissingHost);
    }
    if parsed.port() == Some(0) {
        return Err(CleanUrlError::InvalidPort);
    }

    // Strip a single trailing slash from non-root paths so canonical representation is stable.
    let trimmed_path = parsed.path().trim_end_matches('/').to_owned();
    if trimmed_path.is_empty() {
        parsed.set_path("");
    } else {
        parsed.set_path(&trimmed_path);
    }

    let canonical = if parsed.path() == "/" {
        parsed.as_str().trim_end_matches('/').to_owned()
    } else {
        parsed.as_str().to_owned()
    };

    Ok(CleanUrl { canonical, parsed })
}

fn strip_http_scheme_prefix(raw: &str) -> Option<&str> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        Some(rest)
    } else {
        None
    }
}

fn validate_raw_path(raw_path: &str) -> Result<(), CleanUrlError> {
    if raw_path.is_empty() || raw_path == "/" {
        return Ok(());
    }
    if !raw_path.starts_with('/') {
        return Err(CleanUrlError::AmbiguousPath);
    }
    if raw_path.contains("//") {
        return Err(CleanUrlError::AmbiguousPath);
    }

    // Allow at most a single trailing slash on a non-root base URL (e.g. `/v1/`).
    let without_trailing = raw_path.strip_suffix('/').unwrap_or(raw_path);
    if without_trailing.ends_with('/') {
        return Err(CleanUrlError::AmbiguousPath);
    }

    for segment in without_trailing.split('/').skip(1) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(CleanUrlError::AmbiguousPath);
        }
        validate_path_segment_percent_encoding(segment)?;
    }

    Ok(())
}

fn validate_path_segment_percent_encoding(segment: &str) -> Result<(), CleanUrlError> {
    let bytes = segment.as_bytes();
    let mut decoded_dot_check = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CleanUrlError::AmbiguousPath);
            }
            let hi = hex_val(bytes[i + 1]).ok_or(CleanUrlError::AmbiguousPath)?;
            let lo = hex_val(bytes[i + 2]).ok_or(CleanUrlError::AmbiguousPath)?;
            let decoded = (hi << 4) | lo;
            if matches!(decoded, 0x00..=0x1f | 0x7f | b'/' | b'\\' | b'?' | b'#') {
                return Err(CleanUrlError::AmbiguousPath);
            }
            decoded_dot_check.push(decoded);
            i += 3;
        } else {
            decoded_dot_check.push(bytes[i]);
            i += 1;
        }
    }

    if decoded_dot_check == b"." || decoded_dot_check == b".." {
        return Err(CleanUrlError::AmbiguousPath);
    }
    Ok(())
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_clean_url_canonicalizes_valid_http_and_https_base_urls() {
        let u1 = parse_clean_url("HTTPS://Api.Example.COM/v1/").expect("valid https");
        assert_eq!(u1.as_str(), "https://api.example.com/v1");
        assert_eq!(u1.scheme(), "https");
        assert!(u1.is_https());
        assert_eq!(u1.host(), "api.example.com");
        assert_eq!(u1.port(), None);
        assert_eq!(u1.port_or_known_default(), 443);
        assert_eq!(u1.path(), "/v1");

        let u2 = parse_clean_url("http://127.0.0.1:8080/").expect("valid local http");
        assert_eq!(u2.as_str(), "http://127.0.0.1:8080");
        assert!(!u2.is_https());
        assert_eq!(u2.port(), Some(8080));
        assert_eq!(u2.path(), "");

        let u3 =
            parse_clean_url("https://[::1]:8443/v1beta/models/gemini-2.0-flash:generateContent")
                .expect("valid ipv6 with colon action");
        assert_eq!(u3.host(), "[::1]");
        assert_eq!(u3.port(), Some(8443));
        assert_eq!(u3.path(), "/v1beta/models/gemini-2.0-flash:generateContent");

        let joined = u1
            .join_path("/chat/completions")
            .expect("join clean suffix");
        assert_eq!(
            joined.as_str(),
            "https://api.example.com/v1/chat/completions"
        );
    }

    #[test]
    fn parse_clean_url_rejects_userinfo_query_fragment_ambiguous_paths_and_never_leaks_input() {
        let secret = "super-secret-credential-999";
        let secret_userinfo = format!("https://user:{secret}@api.example.com/v1");
        let err = parse_clean_url(&secret_userinfo).expect_err("must reject userinfo");
        assert_eq!(err, CleanUrlError::UserinfoForbidden);
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));

        let secret_query = format!("https://api.example.com/v1?api_key={secret}");
        let err = parse_clean_url(&secret_query).expect_err("must reject query");
        assert_eq!(err, CleanUrlError::QueryForbidden);
        assert!(!err.to_string().contains(secret));

        let cases = [
            ("", CleanUrlError::Empty),
            (" https://api.example.com", CleanUrlError::InvalidCharacters),
            (
                "https://api.example.com/v1\n",
                CleanUrlError::InvalidCharacters,
            ),
            (
                "https://api.example.com/v1\t/x",
                CleanUrlError::InvalidCharacters,
            ),
            ("ftp://api.example.com/v1", CleanUrlError::UnsupportedScheme),
            ("http:api.example.com/v1", CleanUrlError::UnsupportedScheme),
            ("https://", CleanUrlError::MissingHost),
            ("https:///only-path", CleanUrlError::MissingHost),
            ("https://@api.example.com", CleanUrlError::UserinfoForbidden),
            (
                "https://user@api.example.com",
                CleanUrlError::UserinfoForbidden,
            ),
            ("https://api.example.com:", CleanUrlError::InvalidPort),
            ("https://api.example.com:0/v1", CleanUrlError::InvalidPort),
            ("https://api.example.com/v1?", CleanUrlError::QueryForbidden),
            (
                "https://api.example.com/v1#frag",
                CleanUrlError::FragmentForbidden,
            ),
            (
                "https://api.example.com/v1#",
                CleanUrlError::FragmentForbidden,
            ),
            ("https://api.example.com\\v1", CleanUrlError::AmbiguousPath),
            (
                "https://api.example.com/v1/../admin",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/./x",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1//x",
                CleanUrlError::AmbiguousPath,
            ),
            ("https://api.example.com//v1", CleanUrlError::AmbiguousPath),
            ("https://api.example.com/v1//", CleanUrlError::AmbiguousPath),
            (
                "https://api.example.com/v1/%2e%2e/admin",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/.%2E/admin",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/a%2fb",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/a%5cb",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/a%00b",
                CleanUrlError::AmbiguousPath,
            ),
            (
                "https://api.example.com/v1/%zz",
                CleanUrlError::AmbiguousPath,
            ),
        ];

        for (raw, expected) in cases {
            assert_eq!(
                parse_clean_url(raw),
                Err(expected),
                "unexpected result for `{raw}`"
            );
        }

        let base = parse_clean_url("https://api.example.com/v1").expect("valid");
        assert_eq!(
            base.join_path("../secret"),
            Err(CleanUrlError::AmbiguousPath)
        );
        assert_eq!(
            base.join_path("/models?key=1"),
            Err(CleanUrlError::QueryForbidden)
        );
    }
}

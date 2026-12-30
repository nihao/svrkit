//! Pure zero-I/O `http::HeaderMap` parsing primitives for single-valued headers, byte-safe
//! `Cookie` lookup/extraction, `Authorization: Bearer` extraction, and conflicting-credential
//! detection (`SK-AR-02`).

use http::header::AsHeaderName;
use http::{HeaderMap, HeaderName, header};
use svrkit_core::ApplicationError;

use crate::protocol::auth_header::{BearerTokenError, parse_bearer_authorization};

/// Errors produced when reading a single-valued HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SingleHeaderError {
    #[error("header value is not valid ASCII/UTF-8")]
    InvalidText,
    #[error("duplicate HTTP header")]
    Duplicate,
}

/// Error returned when extracting a named `Cookie` fails (invalid UTF-8 value, empty value, or
/// duplicate occurrences of the target cookie).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid or duplicate cookie header")]
pub struct CookieHeaderError;

/// Error returned when conflicting authentication credentials are presented together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialConflictError {
    /// Target session cookie appeared with invalid UTF-8, empty value, or duplicates.
    #[error("invalid or duplicate session cookie")]
    InvalidCookie,
    /// Conflicting credential headers (e.g. `Authorization` alongside session `Cookie` or a
    /// forbidden header) were presented simultaneously.
    #[error("conflicting authentication credentials presented")]
    ConflictingCredentials,
}

impl CredentialConflictError {
    /// Converts this conflict error into its fail-closed `401` [`ApplicationError`].
    #[must_use]
    pub fn to_application_error(self) -> ApplicationError {
        match self {
            Self::InvalidCookie => ApplicationError::unauthenticated(
                "INVALID_COOKIE",
                "Invalid or duplicate session cookie",
            ),
            Self::ConflictingCredentials => ApplicationError::unauthenticated(
                "CONFLICTING_CREDENTIALS",
                "Conflicting authentication credentials presented",
            ),
        }
    }
}

/// Extracts at most one header value for `name`, rejecting duplicate headers and non-UTF8/non-ASCII
/// bytes.
pub fn single_header_value<K: AsHeaderName>(
    headers: &HeaderMap,
    name: K,
) -> Result<Option<&str>, SingleHeaderError> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(http::HeaderValue::to_str)
        .transpose()
        .map_err(|_| SingleHeaderError::InvalidText)?;
    if values.next().is_some() {
        return Err(SingleHeaderError::Duplicate);
    }
    Ok(value)
}

/// Extracts an optional `Authorization: Bearer <token>` from `headers`.
///
/// - Absent `Authorization` header -> `Ok(None)`
/// - Duplicate, invalid text, wrong scheme, or malformed Bearer token -> `Err(BearerTokenError)`
pub fn extract_optional_bearer_token(
    headers: &HeaderMap,
) -> Result<Option<&str>, BearerTokenError> {
    let Some(raw) =
        single_header_value(headers, header::AUTHORIZATION).map_err(|_| BearerTokenError)?
    else {
        return Ok(None);
    };
    parse_bearer_authorization(raw).map(Some)
}

/// Splits a raw `Cookie` pair (`name=value`) at the byte level, trimming surrounding ASCII
/// whitespace so unrelated non-UTF-8 cookies do not break parsing.
#[must_use]
pub fn split_cookie_pair(raw_pair: &[u8]) -> Option<(&[u8], &[u8])> {
    let pair = raw_pair.trim_ascii();
    let eq_idx = pair.iter().position(|&b| b == b'=')?;
    let name = pair.get(..eq_idx)?.trim_ascii();
    let val = pair.get(eq_idx + 1..)?.trim_ascii();
    Some((name, val))
}

/// Returns `true` if any `Cookie` header contains a pair whose trimmed name matches `cookie_name`.
///
/// Operates directly on raw header bytes so unrelated non-UTF-8 cookies never interfere with
/// presence detection.
#[must_use]
pub fn has_cookie_named(headers: &HeaderMap, cookie_name: &str) -> bool {
    let target = cookie_name.trim();
    if target.is_empty() {
        return false;
    }
    let target_bytes = target.as_bytes();
    for value in headers.get_all(header::COOKIE) {
        for raw_pair in value.as_bytes().split(|&b| b == b';') {
            if let Some((name, _)) = split_cookie_pair(raw_pair)
                && name == target_bytes
            {
                return true;
            }
        }
    }
    false
}

/// Extracts a single named cookie value across all `Cookie` headers at the byte level.
///
/// - Unrelated cookies carrying non-UTF-8 bytes are safely ignored.
/// - Duplicate occurrences, empty values, or non-UTF-8 bytes for `cookie_name` return
///   `Err(CookieHeaderError)`.
/// - Returns `Ok(None)` when `cookie_name` is absent (or blank).
pub fn extract_cookie_value<'a>(
    headers: &'a HeaderMap,
    cookie_name: &str,
) -> Result<Option<&'a str>, CookieHeaderError> {
    let target = cookie_name.trim();
    if target.is_empty() {
        return Ok(None);
    }
    let target_bytes = target.as_bytes();
    let mut found: Option<&'a str> = None;
    for value in headers.get_all(header::COOKIE) {
        for raw_pair in value.as_bytes().split(|&b| b == b';') {
            let Some((name, val)) = split_cookie_pair(raw_pair) else {
                continue;
            };
            if name == target_bytes {
                if found.is_some() {
                    return Err(CookieHeaderError);
                }
                let token = std::str::from_utf8(val).map_err(|_| CookieHeaderError)?;
                if token.is_empty() {
                    return Err(CookieHeaderError);
                }
                found = Some(token);
            }
        }
    }
    Ok(found)
}

/// Detects conflicting authentication credentials across `headers`:
/// - When `session_cookie_name` is `Some(name)`, checks that named cookie (rejecting duplicate,
///   empty, or non-UTF-8 target cookies with [`CredentialConflictError::InvalidCookie`]); when
///   `None`, treats any `Cookie` header as a session credential.
/// - Rejects requests combining `Authorization` with the session cookie, or combining either
///   credential with any header in `forbidden_headers`.
pub fn check_conflicting_credentials(
    headers: &HeaderMap,
    session_cookie_name: Option<&str>,
    forbidden_headers: &[HeaderName],
) -> Result<(), CredentialConflictError> {
    let has_auth = headers.contains_key(header::AUTHORIZATION);
    let has_session_cookie = match session_cookie_name {
        Some(name) => extract_cookie_value(headers, name)
            .map_err(|_| CredentialConflictError::InvalidCookie)?
            .is_some(),
        None => headers.contains_key(header::COOKIE),
    };
    let has_forbidden = forbidden_headers
        .iter()
        .any(|name| headers.contains_key(name));

    if (has_auth && has_session_cookie) || ((has_auth || has_session_cookie) && has_forbidden) {
        return Err(CredentialConflictError::ConflictingCredentials);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn single_header_value_rejects_duplicates_and_non_utf8() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_header_value(&headers, header::ORIGIN), Ok(None));

        headers.insert(header::ORIGIN, HeaderValue::from_static("https://a.test"));
        assert_eq!(
            single_header_value(&headers, header::ORIGIN),
            Ok(Some("https://a.test"))
        );

        headers.append(header::ORIGIN, HeaderValue::from_static("https://b.test"));
        assert_eq!(
            single_header_value(&headers, header::ORIGIN),
            Err(SingleHeaderError::Duplicate)
        );

        let mut bad = HeaderMap::new();
        bad.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(b"https://\xff.test").expect("valid raw header bytes"),
        );
        assert_eq!(
            single_header_value(&bad, header::ORIGIN),
            Err(SingleHeaderError::InvalidText)
        );
    }

    #[test]
    fn cookie_helpers_ignore_unrelated_non_utf8_and_validate_target_cookie() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_bytes(b"thirdparty=\xff\xfe; theme=dark").expect("raw bytes"),
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-sid=tok_abc; other=1"),
        );

        assert!(has_cookie_named(&headers, "__Host-sid"));
        assert!(!has_cookie_named(&headers, "missing"));
        assert_eq!(
            extract_cookie_value(&headers, "__Host-sid"),
            Ok(Some("tok_abc"))
        );
        assert_eq!(extract_cookie_value(&headers, "missing"), Ok(None));

        // Duplicate target cookie -> error
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("__Host-sid=tok_dup"),
        );
        assert_eq!(
            extract_cookie_value(&headers, "__Host-sid"),
            Err(CookieHeaderError)
        );

        // Non-UTF-8 target cookie -> present, but extraction rejects
        let mut bad_target = HeaderMap::new();
        bad_target.insert(
            header::COOKIE,
            HeaderValue::from_bytes(b"sid=\xff\xfe").expect("raw bytes"),
        );
        assert!(has_cookie_named(&bad_target, "sid"));
        assert_eq!(
            extract_cookie_value(&bad_target, "sid"),
            Err(CookieHeaderError)
        );

        // Empty target cookie -> present, but extraction rejects
        let mut empty_target = HeaderMap::new();
        empty_target.insert(header::COOKIE, HeaderValue::from_static("sid="));
        assert!(has_cookie_named(&empty_target, "sid"));
        assert_eq!(
            extract_cookie_value(&empty_target, "sid"),
            Err(CookieHeaderError)
        );
    }

    #[test]
    fn check_conflicting_credentials_enforces_exclusivity() {
        let forbidden = [HeaderName::from_static("x-api-key")];

        let mut ok_bearer = HeaderMap::new();
        ok_bearer.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer t1"));
        ok_bearer.insert(header::COOKIE, HeaderValue::from_static("theme=dark"));
        assert_eq!(
            check_conflicting_credentials(&ok_bearer, Some("__Host-sid"), &forbidden),
            Ok(())
        );
        assert_eq!(
            check_conflicting_credentials(&ok_bearer, None, &forbidden),
            Err(CredentialConflictError::ConflictingCredentials)
        );

        let mut both = ok_bearer;
        both.append(header::COOKIE, HeaderValue::from_static("__Host-sid=s1"));
        assert_eq!(
            check_conflicting_credentials(&both, Some("__Host-sid"), &forbidden),
            Err(CredentialConflictError::ConflictingCredentials)
        );

        let mut with_forbidden = HeaderMap::new();
        with_forbidden.insert(header::COOKIE, HeaderValue::from_static("__Host-sid=s1"));
        with_forbidden.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_static("k1"),
        );
        assert_eq!(
            check_conflicting_credentials(&with_forbidden, Some("__Host-sid"), &forbidden),
            Err(CredentialConflictError::ConflictingCredentials)
        );
    }
}

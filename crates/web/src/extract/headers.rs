//! Strict HTTP header extractors for authorization, cookies, content-type, and ASCII tokens.

use crate::protocol::auth_header::{BearerTokenError, parse_bearer_authorization};
pub use crate::protocol::idempotency::{HEADER_IDEMPOTENCY_KEY, HEADER_IDEMPOTENCY_REPLAYED};
use axum::extract::MatchedPath;
use axum::http::header::AsHeaderName;
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};

pub const HEADER_AUTHORIZATION: &str = "authorization";
pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// Returns the matched Axum route template (e.g. `/users/{id}`), falling back to the raw URI path.
#[must_use]
pub fn route_template(parts: &Parts) -> &str {
    parts
        .extensions
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or_else(|| parts.uri.path())
}

/// Returns the request target `path?query` (or `path` if no query is present).
#[must_use]
pub fn target_uri(parts: &Parts) -> &str {
    parts
        .uri
        .path_and_query()
        .map_or(parts.uri.path(), |pq| pq.as_str())
}

/// Errors produced when reading a single-valued HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SingleHeaderError {
    #[error("header value is not valid ASCII/UTF-8")]
    InvalidText,
    #[error("duplicate HTTP header")]
    Duplicate,
}

/// Extracts at most one header value for `name`, rejecting duplicates and non-UTF8 bytes.
pub fn single_header<K: AsHeaderName>(
    headers: &HeaderMap,
    name: K,
) -> Result<Option<&str>, SingleHeaderError> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(axum::http::HeaderValue::to_str)
        .transpose()
        .map_err(|_| SingleHeaderError::InvalidText)?;
    if values.next().is_some() {
        return Err(SingleHeaderError::Duplicate);
    }
    Ok(value)
}

/// Extracts the bare media type (before any `;` parameters) from a single `Content-Type` header.
#[must_use]
pub fn content_type(headers: &HeaderMap) -> Option<&str> {
    let media_type = single_header(headers, header::CONTENT_TYPE)
        .ok()??
        .split(';')
        .next()?
        .trim();
    (!media_type.is_empty()).then_some(media_type)
}

/// Error returned when reading or validating a `Cookie` header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid or duplicate cookie header")]
pub struct CookieHeaderError;

/// Extracts a required `Authorization: Bearer <token>` matching visible non-whitespace ASCII
/// (`0x21..=0x7e`, `1..=4096` bytes).
pub fn bearer_token_raw(headers: &HeaderMap) -> Result<String, BearerTokenError> {
    let raw = single_header(headers, header::AUTHORIZATION)
        .map_err(|_| BearerTokenError)?
        .ok_or(BearerTokenError)?;
    parse_bearer_authorization(raw).map(str::to_owned)
}

/// Extracts a required `Bearer` token while rejecting `Cookie` and any caller-specified
/// conflicting headers (preventing ambient/dual-credential confusion).
pub fn bearer_token_strict(
    headers: &HeaderMap,
    forbidden_headers: &[&str],
) -> Result<String, BearerTokenError> {
    if headers.contains_key(header::COOKIE)
        || forbidden_headers
            .iter()
            .any(|name| headers.contains_key(*name))
    {
        return Err(BearerTokenError);
    }
    bearer_token_raw(headers)
}

/// Extracts an optional `Authorization: Bearer <token>` slice.
///
/// - Absent `Authorization` header -> `Ok(None)`.
/// - Duplicate, non-ASCII, wrong scheme, empty, whitespace-containing, or >4096 byte token
///   -> `Err(BearerTokenError)`.
/// - Accepts any printable non-whitespace ASCII token (`0x21..=0x7e`), including structured
///   tokens such as `tok_...` or `TOK1.payload.sig`.
pub fn extract_optional_bearer_str(headers: &HeaderMap) -> Result<Option<&str>, BearerTokenError> {
    let Some(raw) = single_header(headers, header::AUTHORIZATION).map_err(|_| BearerTokenError)?
    else {
        return Ok(None);
    };
    parse_bearer_authorization(raw).map(Some)
}

/// Extracts a single named cookie value across all `Cookie` headers, rejecting duplicates
/// or empty values for `name`.
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Result<Option<String>, CookieHeaderError> {
    let mut found: Option<String> = None;
    for header_val in headers.get_all(header::COOKIE) {
        let raw = header_val.to_str().map_err(|_| CookieHeaderError)?;
        for pair in raw.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if found.is_some() || value.is_empty() {
                    return Err(CookieHeaderError);
                }
                found = Some(value.to_owned());
            }
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};
    use svrkit_core::crypto::base64_std_encode;

    use crate::protocol::auth_header::{
        BasicAuthError, decode_basic_component, parse_basic_auth_str, valid_ascii_header_token,
    };

    use super::*;

    #[test]
    fn single_header_and_content_type_reject_duplicates() {
        let mut headers = HeaderMap::new();
        assert_eq!(single_header(&headers, HEADER_REQUEST_ID).unwrap(), None);

        headers.insert(
            HeaderName::from_static(HEADER_REQUEST_ID),
            HeaderValue::from_static("req-1"),
        );
        assert_eq!(
            single_header(&headers, HEADER_REQUEST_ID).unwrap(),
            Some("req-1")
        );

        headers.append(
            HeaderName::from_static(HEADER_REQUEST_ID),
            HeaderValue::from_static("req-2"),
        );
        assert_eq!(
            single_header(&headers, HEADER_REQUEST_ID).unwrap_err(),
            SingleHeaderError::Duplicate
        );

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert_eq!(content_type(&headers), Some("application/json"));
    }

    #[test]
    fn bearer_extractors_validate_strict_and_optional_forms() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_optional_bearer_str(&headers).unwrap(), None);
        assert_eq!(bearer_token_raw(&headers), Err(BearerTokenError));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer TOK1.payload_1-2.sig"),
        );
        assert_eq!(bearer_token_raw(&headers).unwrap(), "TOK1.payload_1-2.sig");
        assert_eq!(
            extract_optional_bearer_str(&headers).unwrap(),
            Some("TOK1.payload_1-2.sig")
        );
        assert_eq!(
            bearer_token_strict(&headers, &["x-assertion"]).unwrap(),
            "TOK1.payload_1-2.sig"
        );

        headers.insert(
            HeaderName::from_static("x-assertion"),
            HeaderValue::from_static("conflict"),
        );
        assert_eq!(
            bearer_token_strict(&headers, &["x-assertion"]),
            Err(BearerTokenError)
        );
        headers.remove("x-assertion");

        headers.insert(header::COOKIE, HeaderValue::from_static("sid=abc"));
        assert_eq!(bearer_token_strict(&headers, &[]), Err(BearerTokenError));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(extract_optional_bearer_str(&headers), Err(BearerTokenError));

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer token with space"),
        );
        assert_eq!(extract_optional_bearer_str(&headers), Err(BearerTokenError));
    }

    #[test]
    fn cookie_basic_auth_and_ascii_token_validation() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; session=tok123; b=2"),
        );
        assert_eq!(
            cookie_value(&headers, "session").unwrap().as_deref(),
            Some("tok123")
        );
        assert_eq!(cookie_value(&headers, "missing").unwrap(), None);

        headers.append(header::COOKIE, HeaderValue::from_static("session=dup"));
        assert_eq!(cookie_value(&headers, "session"), Err(CookieHeaderError));

        let encoded = base64_std_encode(b"alice+1%40ex:s%3Aecret");
        let raw_header = format!("Basic {encoded}");
        assert_eq!(
            parse_basic_auth_str(&raw_header, false).unwrap(),
            ("alice+1%40ex".into(), "s%3Aecret".into())
        );
        assert_eq!(
            parse_basic_auth_str(&raw_header, true).unwrap(),
            ("alice 1@ex".into(), "s:ecret".into())
        );
        assert_eq!(decode_basic_component("bad%2"), Err(BasicAuthError));
        assert_eq!(decode_basic_component("bad%ZZ"), Err(BasicAuthError));

        assert_eq!(valid_ascii_header_token("  req-123  ", 16), Some("req-123"));
        assert_eq!(valid_ascii_header_token("   ", 16), None);
        assert_eq!(valid_ascii_header_token("12345", 4), None);
        assert_eq!(valid_ascii_header_token("bad\x07bell", 16), None);
    }
}

//! Strict HTTP header extractors for authorization, cookies, content-type, and ASCII tokens.

use axum::http::header::AsHeaderName;
use axum::http::{HeaderMap, header};
use percent_encoding::percent_decode_str;
use svrkit_core::crypto::base64_std_decode;

pub const HEADER_AUTHORIZATION: &str = "authorization";
pub const HEADER_IDEMPOTENCY_KEY: &str = "idempotency-key";
pub const HEADER_REQUEST_ID: &str = "x-request-id";
pub const HEADER_CORRELATION_ID: &str = "x-correlation-id";
pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

const MAX_BEARER_TOKEN_LEN: usize = 4096;
const MAX_BASIC_AUTH_HEADER_LEN: usize = 8192;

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

/// Error returned when parsing or validating a `Bearer` authorization header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid bearer authorization credential")]
pub struct BearerTokenError;

/// Error returned when parsing or decoding a `Basic` authorization header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid basic authorization credential")]
pub struct BasicAuthError;

/// Error returned when reading or validating a `Cookie` header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid or duplicate cookie header")]
pub struct CookieHeaderError;

/// Extracts a required `Authorization: Bearer <token>` matching `[A-Za-z0-9\-_.]{1,4096}`.
pub fn bearer_token_raw(headers: &HeaderMap) -> Result<String, BearerTokenError> {
    let raw = single_header(headers, header::AUTHORIZATION)
        .map_err(|_| BearerTokenError)?
        .ok_or(BearerTokenError)?;
    let (scheme, token) = raw.split_once(' ').ok_or(BearerTokenError)?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BearerTokenError);
    }
    Ok(token.to_owned())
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
///   tokens such as `sps1_...` or `SPT1.payload.sig`.
pub fn extract_optional_bearer_str(headers: &HeaderMap) -> Result<Option<&str>, BearerTokenError> {
    let Some(raw) = single_header(headers, header::AUTHORIZATION).map_err(|_| BearerTokenError)?
    else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once(' ').ok_or(BearerTokenError)?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(BearerTokenError);
    }
    let token = rest.trim();
    if token.is_empty()
        || token.len() > MAX_BEARER_TOKEN_LEN
        || !token.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(BearerTokenError);
    }
    Ok(Some(token))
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

/// Strictly decodes an RFC 6749 §2.3.1 `application/x-www-form-urlencoded` Basic Auth component.
pub fn decode_basic_component(raw: &str) -> Result<String, BasicAuthError> {
    let mut rest = raw.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        if byte == b'%' {
            let Some((hex, after)) = tail.split_at_checked(2) else {
                return Err(BasicAuthError);
            };
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return Err(BasicAuthError);
            }
            rest = after;
        } else {
            rest = tail;
        }
    }
    percent_decode_str(&raw.replace('+', " "))
        .decode_utf8()
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| BasicAuthError)
}

/// Parses an `Authorization: Basic <base64>` header string into `(username, password)`.
pub fn parse_basic_auth_str(
    raw: &str,
    rfc6749_decode: bool,
) -> Result<(String, String), BasicAuthError> {
    if raw.len() > MAX_BASIC_AUTH_HEADER_LEN {
        return Err(BasicAuthError);
    }
    let Some((scheme, encoded)) = raw.split_once(' ') else {
        return Err(BasicAuthError);
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return Err(BasicAuthError);
    }
    let decoded_bytes = base64_std_decode(encoded.trim_start_matches(' ')).ok_or(BasicAuthError)?;
    let decoded = String::from_utf8(decoded_bytes).map_err(|_| BasicAuthError)?;
    let (user, pass) = decoded.split_once(':').ok_or(BasicAuthError)?;
    if rfc6749_decode {
        Ok((decode_basic_component(user)?, decode_basic_component(pass)?))
    } else {
        Ok((user.to_owned(), pass.to_owned()))
    }
}

/// Validates a trimmed printable ASCII header token (`1..=max_len`, bytes `0x20..=0x7e`).
#[must_use]
pub fn valid_ascii_header_token(raw: &str, max_len: usize) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.len() <= max_len
        && trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    .then_some(trimmed)
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};
    use svrkit_core::crypto::base64_std_encode;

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
            HeaderValue::from_static("Bearer SPT1.payload_1-2.sig"),
        );
        assert_eq!(bearer_token_raw(&headers).unwrap(), "SPT1.payload_1-2.sig");
        assert_eq!(
            extract_optional_bearer_str(&headers).unwrap(),
            Some("SPT1.payload_1-2.sig")
        );
        assert_eq!(
            bearer_token_strict(&headers, &["x-assertion"]).unwrap(),
            "SPT1.payload_1-2.sig"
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

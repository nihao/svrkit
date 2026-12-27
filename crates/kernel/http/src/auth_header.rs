//! Pure, zero-Axum HTTP `Authorization` (`Bearer` / `Basic`) and printable ASCII header token
//! parsers (`SK-AR-02`).

use percent_encoding::percent_decode_str;
use svrkit_core::crypto::base64_std_decode;

/// Maximum permitted `Bearer` token byte length (`4096` bytes).
pub const MAX_BEARER_TOKEN_LEN: usize = 4096;

/// Maximum permitted raw `Authorization: Basic ...` header length (`8192` bytes).
pub const MAX_BASIC_AUTH_HEADER_LEN: usize = 8192;

/// Error returned when parsing or validating a `Bearer` authorization header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid bearer authorization credential")]
pub struct BearerTokenError;

/// Error returned when parsing or decoding a `Basic` authorization header fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid basic authorization credential")]
pub struct BasicAuthError;

/// Parses an `Authorization: Bearer <token>` header value under a unified visible non-whitespace
/// ASCII charset (`0x21..=0x7e`, `1..=4096` bytes).
///
/// Rejects wrong schemes, empty tokens, embedded whitespace, non-ASCII/control characters, and
/// oversized tokens.
pub fn parse_bearer_authorization(raw: &str) -> Result<&str, BearerTokenError> {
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
    Ok(token)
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
    let input = if raw.contains('+') {
        std::borrow::Cow::Owned(raw.replace('+', " "))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    percent_decode_str(&input)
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

/// Validates a trimmed visible non-whitespace ASCII header token (`1..=max_len`, bytes `0x21..=0x7e`).
///
/// Embedded spaces (`0x20`), control characters, and non-ASCII bytes are strictly rejected.
#[must_use]
pub fn valid_ascii_header_token(raw: &str, max_len: usize) -> Option<&str> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()
        && trimmed.len() <= max_len
        && trimmed.bytes().all(|b| (0x21..=0x7e).contains(&b)))
    .then_some(trimmed)
}

#[cfg(test)]
mod tests {
    use svrkit_core::crypto::base64_std_encode;

    use super::*;

    #[test]
    fn bearer_parser_unifies_visible_ascii_bounds_and_rejects_malformed() {
        assert_eq!(
            parse_bearer_authorization("Bearer TOK1.payload_1-2.sig"),
            Ok("TOK1.payload_1-2.sig")
        );
        assert_eq!(
            parse_bearer_authorization("bearer   tok:v1/abc+def=  "),
            Ok("tok:v1/abc+def=")
        );
        assert_eq!(
            parse_bearer_authorization("Basic dXNlcjpwYXNz"),
            Err(BearerTokenError)
        );
        assert_eq!(parse_bearer_authorization("Bearer "), Err(BearerTokenError));
        assert_eq!(
            parse_bearer_authorization("Bearer token with space"),
            Err(BearerTokenError)
        );
        assert_eq!(
            parse_bearer_authorization(&format!("Bearer {}", "a".repeat(MAX_BEARER_TOKEN_LEN + 1))),
            Err(BearerTokenError)
        );
    }

    #[test]
    fn basic_auth_and_ascii_header_token_parsers_enforce_strict_syntax() {
        let encoded = base64_std_encode(b"alice+1%40ex:s%3Aecret");
        let raw_header = format!("Basic {encoded}");
        assert_eq!(
            parse_basic_auth_str(&raw_header, false),
            Ok(("alice+1%40ex".into(), "s%3Aecret".into()))
        );
        assert_eq!(
            parse_basic_auth_str(&raw_header, true),
            Ok(("alice 1@ex".into(), "s:ecret".into()))
        );
        assert_eq!(decode_basic_component("bad%2"), Err(BasicAuthError));
        assert_eq!(decode_basic_component("bad%ZZ"), Err(BasicAuthError));

        assert_eq!(valid_ascii_header_token("  req-123  ", 16), Some("req-123"));
        assert_eq!(valid_ascii_header_token("req 123", 16), None);
        assert_eq!(valid_ascii_header_token("   ", 16), None);
        assert_eq!(valid_ascii_header_token("12345", 4), None);
        assert_eq!(valid_ascii_header_token("bad\x07bell", 16), None);
    }
}

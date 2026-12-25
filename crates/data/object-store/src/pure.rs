//! Pure, zero-I/O, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) presigning,
//! request header signing, validated object keys, content-addressed SHA-256 paths, and
//! bounded HTTP byte-range parsing/validation.
//!
//! All time-dependent functions take explicit UNIX epoch seconds (`i64`), format UTC timestamps
//! via `jiff` (with default features disabled so no implicit local clock or tzdb is pulled in),
//! and delegate cryptography to `svrkit_core::crypto` (audited `sha2`, `hmac`, `subtle`).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use jiff::civil::DateTime as CivilDateTime;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use svrkit_core::crypto::{constant_time_eq, hex_lower, hmac_sha256, sha256, sha256_hex};

const AWS_SIGV4_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

const AWS_SIGV4_PATH: &AsciiSet = &AWS_SIGV4_COMPONENT.remove(b'/');

/// Maximum SigV4 query-string presigned URL lifetime (7 days, per AWS S3 specification).
pub const MAX_PRESIGN_EXPIRES_SECS: u64 = 7 * 24 * 60 * 60;

/// Maximum length of a validated object-key path segment (`validate_safe_path_segment`).
pub const MAX_SAFE_SEGMENT_LEN: usize = 64;

/// Maximum byte length of a validated [`ObjectKey`] (matches S3's 1024-byte key ceiling).
pub const MAX_OBJECT_KEY_LEN: usize = 1024;

/// Maximum byte length of a single [`ObjectKey`] path segment (POSIX filename ceiling).
pub const MAX_OBJECT_KEY_SEGMENT_LEN: usize = 255;

/// SHA-256 hex digest of an empty byte slice (`""`).
pub const EMPTY_PAYLOAD_SHA256_HEX: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Errors returned during path/key/range validation or AWS SigV4 signing.
///
/// Error messages never embed raw secret keys, session tokens, signatures, or full URLs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PresignError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    InvalidConfig(String),
}

/// Errors returned when constructing or validating a [`ByteRange`] or [`ContentRange`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RangeError {
    #[error("byte range start ({start}) exceeds inclusive end ({end_inclusive})")]
    Inverted { start: u64, end_inclusive: u64 },
    #[error("byte range length must be greater than zero")]
    Empty,
    #[error("byte range arithmetic overflow")]
    Overflow,
    #[error("byte range length ({len}) exceeds maximum allowed ({max_bytes})")]
    ExceedsMaxBytes { len: u64, max_bytes: u64 },
    #[error("invalid Content-Range header: {0}")]
    InvalidContentRange(&'static str),
}

/// Supported HTTP methods for AWS SigV4 presigning and request header signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigV4Method {
    Get,
    Put,
    Head,
    Delete,
}

impl SigV4Method {
    /// Returns the uppercase HTTP method token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
            Self::Head => "HEAD",
            Self::Delete => "DELETE",
        }
    }
}

impl fmt::Display for SigV4Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bucket addressing mode for S3-compatible endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum S3AddressingStyle {
    /// Auto-detects path-style for bare `s3.*` / `*.r2.cloudflarestorage.com` endpoints
    /// and otherwise relies on the endpoint path or virtual-hosted hostname.
    #[default]
    Auto,
    /// Always includes `/{bucket}` in the canonical request path (MinIO, local mocks, path-style S3).
    PathStyle,
    /// Bucket is carried by the endpoint hostname (`https://{bucket}.s3.amazonaws.com`).
    VirtualHosted,
}

/// Target resource for header-signed SigV4 requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigV4Target<'a> {
    /// Bucket-level operation (e.g., `HEAD` bucket readiness probe, `GET /?lifecycle`).
    Bucket,
    /// Object-level operation targeting a non-empty relative key.
    Object(&'a str),
}

/// Payload representation for `x-amz-content-sha256` during SigV4 header signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigV4Payload<'a> {
    /// Empty request body (uses `EMPTY_PAYLOAD_SHA256_HEX`).
    Empty,
    /// Raw request payload bytes hashed with SHA-256.
    Bytes(&'a [u8]),
    /// Precomputed 64-character lowercase SHA-256 hex digest.
    Sha256Hex(&'a str),
    /// Explicit `UNSIGNED-PAYLOAD` marker.
    UnsignedPayload,
}

/// Validated 32-byte SHA-256 digest with constant-time equality comparison.
#[derive(Clone, Copy, Eq)]
pub struct Sha256Digest([u8; 32]);

impl PartialEq for Sha256Digest {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Sha256Digest").field(&self.to_hex()).finish()
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Sha256Digest {
    /// Computes the SHA-256 digest of `data` via `svrkit_core::crypto::sha256`.
    #[must_use]
    pub fn of_bytes(data: &[u8]) -> Self {
        Self(sha256(data))
    }

    /// Wraps a raw 32-byte digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a strict 64-character lowercase hexadecimal SHA-256 digest.
    pub fn from_hex(hex: &str) -> Result<Self, PresignError> {
        let raw = hex.as_bytes();
        if raw.len() != 64 {
            return Err(PresignError::BadRequest(
                "sha256 digest must be exactly 64 lowercase hex characters".into(),
            ));
        }
        let mut out = [0_u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = decode_lower_hex_nibble(raw[i * 2])?;
            let lo = decode_lower_hex_nibble(raw[i * 2 + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    /// Returns the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats the digest as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex_lower(&self.0)
    }
}

fn decode_lower_hex_nibble(byte: u8) -> Result<u8, PresignError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(PresignError::BadRequest(
            "sha256 digest must contain only lowercase hexadecimal characters [0-9a-f]".into(),
        )),
    }
}

/// Validated, traversal-safe relative object storage key.
///
/// Guarantees:
/// - Non-empty, `<= 1024` bytes.
/// - No leading `/`, trailing `/`, or empty (`//`) segments.
/// - Every `/`-separated segment is `1..=255` ASCII bytes, starts with `[A-Za-z0-9_-]`
///   (forbidding `.`, `..`, and dot-prefixed hidden/temp files), and contains only
///   `[A-Za-z0-9._-]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey(String);

impl ObjectKey {
    /// Parses and validates a relative storage object key.
    pub fn parse(raw: &str) -> Result<Self, PresignError> {
        if raw.is_empty() || raw.len() > MAX_OBJECT_KEY_LEN {
            return Err(PresignError::BadRequest(format!(
                "object key must be 1..={MAX_OBJECT_KEY_LEN} ASCII bytes"
            )));
        }
        if raw.starts_with('/') || raw.ends_with('/') {
            return Err(PresignError::BadRequest(
                "object key must not start or end with '/'".into(),
            ));
        }

        for segment in raw.split('/') {
            if segment.is_empty() || segment.len() > MAX_OBJECT_KEY_SEGMENT_LEN {
                return Err(PresignError::BadRequest(format!(
                    "object key segment must be 1..={MAX_OBJECT_KEY_SEGMENT_LEN} ASCII bytes"
                )));
            }
            let bytes = segment.as_bytes();
            let first = bytes[0];
            if !(first.is_ascii_alphanumeric() || first == b'_' || first == b'-') {
                return Err(PresignError::BadRequest(
                    "object key segment must start with [A-Za-z0-9_-] (no leading '.' or special chars)"
                        .into(),
                ));
            }
            if !bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(PresignError::BadRequest(
                    "object key segment contains forbidden characters; only [A-Za-z0-9._-] allowed"
                        .into(),
                ));
            }
        }

        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated relative key string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Iterates over each validated path segment.
    pub fn segments(&self) -> std::str::Split<'_, char> {
        self.0.split('/')
    }

    /// Attempts to extract a trailing content-addressed [`Sha256Digest`] from this key's final
    /// segment (validating sharded `{d[0..2]}/{d[2..4]}/{d}` layout when at least 3 segments exist).
    pub fn content_addressed_digest(&self) -> Result<Sha256Digest, PresignError> {
        let parts: Vec<&str> = self.0.split('/').collect();
        if parts.len() < 3 {
            return Err(PresignError::BadRequest(
                "content-addressed key must have at least 3 sharded segments (<h0>/<h1>/<sha256>)"
                    .into(),
            ));
        }
        let n = parts.len();
        let digest = Sha256Digest::from_hex(parts[n - 1])?;
        let hex = parts[n - 1];
        if parts[n - 3] != &hex[0..2] || parts[n - 2] != &hex[2..4] {
            return Err(PresignError::BadRequest(
                "content-addressed key shard directories do not match SHA-256 digest prefix".into(),
            ));
        }
        Ok(digest)
    }
}

impl fmt::Display for ObjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ObjectKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validates an object-key path segment against `[A-Za-z0-9_-]{1,64}` to prevent path traversal
/// (`..`, `/`, `\`, whitespace, or control characters).
pub fn validate_safe_path_segment(field: &str, value: &str) -> Result<(), PresignError> {
    if value.is_empty() || value.len() > MAX_SAFE_SEGMENT_LEN {
        return Err(PresignError::BadRequest(format!(
            "{field} must be 1..={MAX_SAFE_SEGMENT_LEN} ASCII characters matching [A-Za-z0-9_-]"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(PresignError::BadRequest(format!(
            "{field} contains forbidden characters; only [A-Za-z0-9_-] allowed"
        )));
    }
    Ok(())
}

/// Builds a sharded content-addressed [`ObjectKey`] from an optional `/`-separated safe `prefix`
/// and a strict 64-character lowercase SHA-256 hex digest:
/// - empty `prefix` -> `{h[0..2]}/{h[2..4]}/{h}`
/// - non-empty `prefix` -> `{prefix}/{h[0..2]}/{h[2..4]}/{h}`
pub fn content_addressed_key(prefix: &str, sha256_hex: &str) -> Result<ObjectKey, PresignError> {
    let digest = Sha256Digest::from_hex(sha256_hex)?;
    content_addressed_key_for_digest(prefix, &digest)
}

/// Builds a sharded content-addressed [`ObjectKey`] from an optional safe `prefix` and
/// [`Sha256Digest`].
pub fn content_addressed_key_for_digest(
    prefix: &str,
    digest: &Sha256Digest,
) -> Result<ObjectKey, PresignError> {
    let hex = digest.to_hex();
    let shard1 = &hex[0..2];
    let shard2 = &hex[2..4];

    if prefix.is_empty() {
        return ObjectKey::parse(&format!("{shard1}/{shard2}/{hex}"));
    }

    if prefix.starts_with('/') || prefix.ends_with('/') {
        return Err(PresignError::BadRequest(
            "content-addressed prefix must not start or end with '/'".into(),
        ));
    }
    for segment in prefix.split('/') {
        validate_safe_path_segment("prefix segment", segment)?;
    }

    ObjectKey::parse(&format!("{prefix}/{shard1}/{shard2}/{hex}"))
}

/// Inclusive, non-empty, overflow-checked HTTP byte range (`bytes=start-end_inclusive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    start: u64,
    end_inclusive: u64,
}

impl ByteRange {
    /// Creates an inclusive byte range `[start, end_inclusive]`, rejecting inverted or
    /// overflowing (`0..=u64::MAX`) spans.
    pub fn new(start: u64, end_inclusive: u64) -> Result<Self, RangeError> {
        if start > end_inclusive {
            return Err(RangeError::Inverted {
                start,
                end_inclusive,
            });
        }
        let span = end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or(RangeError::Overflow)?;
        if span == 0 {
            return Err(RangeError::Empty);
        }
        Ok(Self {
            start,
            end_inclusive,
        })
    }

    /// Creates a byte range starting at `offset` spanning exactly `len` bytes (`len >= 1`).
    pub fn from_offset_len(offset: u64, len: u64) -> Result<Self, RangeError> {
        if len == 0 {
            return Err(RangeError::Empty);
        }
        let end_inclusive = offset.checked_add(len - 1).ok_or(RangeError::Overflow)?;
        Self::new(offset, end_inclusive)
    }

    /// Inclusive start byte offset.
    #[must_use]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Inclusive end byte offset.
    #[must_use]
    pub const fn end_inclusive(self) -> u64 {
        self.end_inclusive
    }

    /// Exact number of bytes covered by this range (`end_inclusive - start + 1`).
    #[must_use]
    pub const fn len(self) -> u64 {
        (self.end_inclusive - self.start) + 1
    }

    /// Always `false` since [`ByteRange`] is strictly non-empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    /// Verifies that `self.len() <= max_bytes` and returns `self.len()`.
    pub fn validate_max_bytes(self, max_bytes: u64) -> Result<u64, RangeError> {
        let len = self.len();
        if len > max_bytes {
            return Err(RangeError::ExceedsMaxBytes { len, max_bytes });
        }
        Ok(len)
    }

    /// Formats the RFC 9110 `Range` header value (`bytes=<start>-<end>`).
    #[must_use]
    pub fn to_http_header(self) -> String {
        format!("bytes={}-{}", self.start, self.end_inclusive)
    }
}

/// Parsed HTTP `Content-Range` response header (`bytes start-end/total` or `bytes */total`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentRange {
    /// Satisfied byte range (`206 Partial Content`): `bytes <start>-<end>/<total>`.
    Bytes {
        start: u64,
        end_inclusive: u64,
        total_len: u64,
    },
    /// Unsatisfiable range (`416 Range Not Satisfiable`): `bytes */<total>`.
    Unsatisfied { total_len: u64 },
}

/// Strictly parses an HTTP `Content-Range` header value.
///
/// Rejects unknown units, missing total length (`*`), inverted ranges, `end >= total`, or
/// malformed syntax.
pub fn parse_content_range(header: &str) -> Result<ContentRange, RangeError> {
    let trimmed = header.trim();
    let Some(rest) = trimmed.strip_prefix("bytes ") else {
        return Err(RangeError::InvalidContentRange(
            "expected 'bytes ' unit prefix",
        ));
    };
    let Some((range_part, total_part)) = rest.split_once('/') else {
        return Err(RangeError::InvalidContentRange("missing '/' total length"));
    };
    if total_part == "*" || total_part.is_empty() || !total_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(RangeError::InvalidContentRange(
            "total length must be a concrete unsigned integer",
        ));
    }
    let total_len: u64 = total_part
        .parse()
        .map_err(|_| RangeError::InvalidContentRange("total length overflow"))?;

    if range_part == "*" {
        return Ok(ContentRange::Unsatisfied { total_len });
    }

    let Some((start_str, end_str)) = range_part.split_once('-') else {
        return Err(RangeError::InvalidContentRange(
            "missing '-' in byte range span",
        ));
    };
    if start_str.is_empty()
        || end_str.is_empty()
        || !start_str.bytes().all(|b| b.is_ascii_digit())
        || !end_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(RangeError::InvalidContentRange(
            "byte range bounds must be unsigned integers",
        ));
    }
    let start: u64 = start_str
        .parse()
        .map_err(|_| RangeError::InvalidContentRange("start offset overflow"))?;
    let end_inclusive: u64 = end_str
        .parse()
        .map_err(|_| RangeError::InvalidContentRange("end offset overflow"))?;

    let _ = ByteRange::new(start, end_inclusive)?;
    if end_inclusive >= total_len {
        return Err(RangeError::InvalidContentRange(
            "end offset must be strictly less than total length",
        ));
    }

    Ok(ContentRange::Bytes {
        start,
        end_inclusive,
        total_len,
    })
}

/// Parameters for generating an AWS SigV4 query-string presigned URL for
/// `GET`, `PUT`, `HEAD`, or `DELETE`.
///
/// [`fmt::Debug`] redacts credentials and session tokens.
#[derive(Clone, Copy)]
pub struct PresignRequestUnixParams<'a> {
    pub method: SigV4Method,
    pub endpoint_base_url: &'a str,
    pub bucket: &'a str,
    pub object_key: &'a str,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub addressing_style: S3AddressingStyle,
    pub content_type: Option<&'a str>,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub extra_query_params: &'a [(&'a str, &'a str)],
    pub expires_in_secs: u64,
    pub now_unix_secs: i64,
}

impl fmt::Debug for PresignRequestUnixParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresignRequestUnixParams")
            .field("method", &self.method)
            .field(
                "endpoint_base_url",
                &redact_endpoint_for_debug(self.endpoint_base_url),
            )
            .field("bucket", &self.bucket)
            .field("object_key", &self.object_key)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &self.session_token.map(|_| "[REDACTED]"))
            .field("addressing_style", &self.addressing_style)
            .field("content_type", &self.content_type)
            .field("extra_headers_len", &self.extra_headers.len())
            .field("extra_query_params_len", &self.extra_query_params.len())
            .field("expires_in_secs", &self.expires_in_secs)
            .field("now_unix_secs", &self.now_unix_secs)
            .finish()
    }
}

/// Presigned URL wrapper whose [`fmt::Debug`] and [`fmt::Display`] always redact the
/// query string (`X-Amz-Credential`, `X-Amz-Signature`, `X-Amz-Security-Token`).
///
/// Call [`PresignedUrl::expose_url`] or [`PresignedUrl::into_url`] explicitly when transmitting
/// the live URL to an authorized recipient.
#[derive(Clone, PartialEq, Eq)]
pub struct PresignedUrl(String);

impl PresignedUrl {
    /// Returns the full live presigned URL including query signature parameters.
    #[must_use]
    pub fn expose_url(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the full live presigned URL.
    #[must_use]
    pub fn into_url(self) -> String {
        self.0
    }

    /// Returns a log-safe URL with query parameters replaced by `?[REDACTED]`.
    #[must_use]
    pub fn redacted_url(&self) -> String {
        redact_query_url(&self.0)
    }
}

impl fmt::Debug for PresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PresignedUrl")
            .field(&self.redacted_url())
            .finish()
    }
}

impl fmt::Display for PresignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted_url())
    }
}

/// Parameters for generating AWS SigV4 `Authorization` request headers for
/// `GET`, `PUT`, `HEAD`, or `DELETE`.
///
/// [`fmt::Debug`] redacts credentials and session tokens.
#[derive(Clone, Copy)]
pub struct SignHeadersUnixParams<'a> {
    pub method: SigV4Method,
    pub endpoint_base_url: &'a str,
    pub bucket: &'a str,
    pub target: SigV4Target<'a>,
    pub region: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a str,
    pub session_token: Option<&'a str>,
    pub addressing_style: S3AddressingStyle,
    pub query_params: &'a [(&'a str, &'a str)],
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub payload: SigV4Payload<'a>,
    pub now_unix_secs: i64,
}

impl fmt::Debug for SignHeadersUnixParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignHeadersUnixParams")
            .field("method", &self.method)
            .field(
                "endpoint_base_url",
                &redact_endpoint_for_debug(self.endpoint_base_url),
            )
            .field("bucket", &self.bucket)
            .field("target", &self.target)
            .field("region", &self.region)
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field("session_token", &self.session_token.map(|_| "[REDACTED]"))
            .field("addressing_style", &self.addressing_style)
            .field("query_params_len", &self.query_params.len())
            .field("extra_headers_len", &self.extra_headers.len())
            .field("now_unix_secs", &self.now_unix_secs)
            .finish()
    }
}

/// Output of [`sign_headers_unix`]: target URL and signed HTTP headers ready for transmission.
///
/// [`fmt::Debug`] redacts `authorization`, `signature`, `x-amz-security-token`, and query params.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    method: SigV4Method,
    url: String,
    host: String,
    amz_date: String,
    content_sha256: String,
    signed_headers: String,
    authorization: String,
    signature: String,
    headers: Vec<(String, String)>,
}

impl SignedRequest {
    /// HTTP method signed for this request.
    #[must_use]
    pub const fn method(&self) -> SigV4Method {
        self.method
    }

    /// Full target URL (including canonical query string when present).
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Normalized `host` header value signed in the canonical request.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Formatted `X-Amz-Date` timestamp (`YYYYMMDDTHHMMSSZ`).
    #[must_use]
    pub fn amz_date(&self) -> &str {
        &self.amz_date
    }

    /// Value signed in `x-amz-content-sha256`.
    #[must_use]
    pub fn content_sha256(&self) -> &str {
        &self.content_sha256
    }

    /// Semicolon-separated list of signed header names.
    #[must_use]
    pub fn signed_headers(&self) -> &str {
        &self.signed_headers
    }

    /// Full `Authorization` header value (`AWS4-HMAC-SHA256 ...`).
    #[must_use]
    pub fn authorization(&self) -> &str {
        &self.authorization
    }

    /// Lowercase hex SigV4 signature (`64` characters).
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// Lowercase HTTP headers to send on the request (excludes `host` so HTTP clients do not
    /// duplicate it; includes `authorization`, `x-amz-date`, `x-amz-content-sha256`, optional
    /// `x-amz-security-token`, and any extra signed headers).
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("method", &self.method)
            .field("url", &redact_query_url(&self.url))
            .field("host", &self.host)
            .field("amz_date", &self.amz_date)
            .field("content_sha256", &self.content_sha256)
            .field("signed_headers", &self.signed_headers)
            .field("authorization", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

struct SigV4Context<'a> {
    creds: ValidatedCredentials<'a>,
    parsed: ParsedEndpoint,
    canonical_uri: String,
    date_stamp: String,
    amz_date: String,
    credential_scope: String,
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal helper consolidating shared SigV4 request validation and canonical URI/scope setup"
)]
fn prepare_sigv4_context<'a>(
    endpoint_base_url: &str,
    bucket: &str,
    target: SigV4Target<'a>,
    region: &'a str,
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    addressing_style: S3AddressingStyle,
    now_unix_secs: i64,
) -> Result<SigV4Context<'a>, PresignError> {
    let creds = validate_credentials(access_key_id, secret_access_key, session_token, region)?;
    let bucket = validate_bucket_name(bucket)?;
    let validated_target = match target {
        SigV4Target::Bucket => SigV4Target::Bucket,
        SigV4Target::Object(key) => SigV4Target::Object(validate_sigv4_object_key(key)?),
    };
    let parsed = parse_endpoint_url(endpoint_base_url)?;
    let canonical_uri = build_canonical_uri(
        &parsed.host,
        &parsed.base_path,
        bucket,
        validated_target,
        addressing_style,
    );
    let (date_stamp, amz_date) = format_amz_timestamps_unix(now_unix_secs)?;
    let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", creds.region);
    Ok(SigV4Context {
        creds,
        parsed,
        canonical_uri,
        date_stamp,
        amz_date,
        credential_scope,
    })
}

fn compute_sigv4_signature(
    ctx: &SigV4Context<'_>,
    method: SigV4Method,
    canonical_query: &str,
    canonical_headers: &str,
    signed_headers: &str,
    payload_hash: &str,
) -> String {
    let canonical_request = format!(
        "{}\n{}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.as_str(),
        ctx.canonical_uri
    );
    let hashed_canonical_request = sha256_hex(canonical_request.as_bytes());
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{hashed_canonical_request}",
        ctx.amz_date, ctx.credential_scope
    );
    let signing_key = derive_signing_key(
        ctx.creds.secret_access_key,
        &ctx.date_stamp,
        ctx.creds.region,
        "s3",
    );
    hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()))
}

/// Pure, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) query-string presigned
/// URL generator supporting `GET`, `PUT`, `HEAD`, and `DELETE`.
pub fn presign_url_unix(
    params: &PresignRequestUnixParams<'_>,
) -> Result<PresignedUrl, PresignError> {
    let ctx = prepare_sigv4_context(
        params.endpoint_base_url,
        params.bucket,
        SigV4Target::Object(params.object_key),
        params.region,
        params.access_key_id,
        params.secret_access_key,
        params.session_token,
        params.addressing_style,
        params.now_unix_secs,
    )?;
    if params.expires_in_secs == 0 || params.expires_in_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(PresignError::BadRequest(format!(
            "expires_in_secs must be between 1 and {MAX_PRESIGN_EXPIRES_SECS}"
        )));
    }

    let mut canonical_headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    insert_canonical_header(&mut canonical_headers_map, "host", &ctx.parsed.host)?;
    if let Some(content_type) = params.content_type {
        insert_canonical_header(&mut canonical_headers_map, "content-type", content_type)?;
    }
    for &(name, value) in params.extra_headers {
        insert_canonical_header(&mut canonical_headers_map, name, value)?;
    }

    let (canonical_headers, signed_headers) = format_canonical_headers(&canonical_headers_map);

    let credential = format!("{}/{}", ctx.creds.access_key_id, ctx.credential_scope);
    let expires_str = params.expires_in_secs.to_string();
    let mut query_entries: Vec<(&str, &str)> =
        Vec::with_capacity(params.extra_query_params.len() + 6);
    for &(k, v) in params.extra_query_params {
        validate_query_component(k, v)?;
        if k.eq_ignore_ascii_case("X-Amz-Signature")
            || k.eq_ignore_ascii_case("X-Amz-Algorithm")
            || k.eq_ignore_ascii_case("X-Amz-Credential")
            || k.eq_ignore_ascii_case("X-Amz-Date")
            || k.eq_ignore_ascii_case("X-Amz-Expires")
            || k.eq_ignore_ascii_case("X-Amz-SignedHeaders")
            || k.eq_ignore_ascii_case("X-Amz-Security-Token")
        {
            return Err(PresignError::BadRequest(
                "extra_query_params must not override reserved X-Amz-* signing parameters".into(),
            ));
        }
        query_entries.push((k, v));
    }
    query_entries.push(("X-Amz-Algorithm", "AWS4-HMAC-SHA256"));
    query_entries.push(("X-Amz-Credential", &credential));
    query_entries.push(("X-Amz-Date", &ctx.amz_date));
    query_entries.push(("X-Amz-Expires", &expires_str));
    if let Some(token) = ctx.creds.session_token {
        query_entries.push(("X-Amz-Security-Token", token));
    }
    query_entries.push(("X-Amz-SignedHeaders", &signed_headers));

    let canonical_query = build_canonical_query_string(&query_entries);
    let signature = compute_sigv4_signature(
        &ctx,
        params.method,
        &canonical_query,
        &canonical_headers,
        &signed_headers,
        "UNSIGNED-PAYLOAD",
    );

    Ok(PresignedUrl(format!(
        "{}://{}{}?{canonical_query}&X-Amz-Signature={signature}",
        ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
    )))
}

/// Pure, deterministic AWS Signature Version 4 (`AWS4-HMAC-SHA256`) `Authorization` header
/// signer supporting `GET`, `PUT`, `HEAD`, and `DELETE`.
pub fn sign_headers_unix(
    params: &SignHeadersUnixParams<'_>,
) -> Result<SignedRequest, PresignError> {
    let ctx = prepare_sigv4_context(
        params.endpoint_base_url,
        params.bucket,
        params.target,
        params.region,
        params.access_key_id,
        params.secret_access_key,
        params.session_token,
        params.addressing_style,
        params.now_unix_secs,
    )?;

    let content_sha256 = resolve_payload_hash(params.payload)?;

    for &(k, v) in params.query_params {
        validate_query_component(k, v)?;
    }
    let canonical_query = build_canonical_query_string(params.query_params);

    let mut canonical_headers_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    insert_canonical_header(&mut canonical_headers_map, "host", &ctx.parsed.host)?;
    insert_canonical_header(&mut canonical_headers_map, "x-amz-date", &ctx.amz_date)?;
    insert_canonical_header(
        &mut canonical_headers_map,
        "x-amz-content-sha256",
        &content_sha256,
    )?;
    if let Some(token) = ctx.creds.session_token {
        insert_canonical_header(&mut canonical_headers_map, "x-amz-security-token", token)?;
    }
    for &(name, value) in params.extra_headers {
        let lower = name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "host"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
        ) {
            return Err(PresignError::BadRequest(
                "extra_headers must not override reserved SigV4 headers".into(),
            ));
        }
        insert_canonical_header(&mut canonical_headers_map, name, value)?;
    }

    let (canonical_headers, signed_headers) = format_canonical_headers(&canonical_headers_map);
    let signature = compute_sigv4_signature(
        &ctx,
        params.method,
        &canonical_query,
        &canonical_headers,
        &signed_headers,
        &content_sha256,
    );
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={signature}",
        ctx.creds.access_key_id, ctx.credential_scope
    );

    let mut headers = Vec::with_capacity(canonical_headers_map.len());
    headers.push(("authorization".to_owned(), authorization.clone()));
    for (name, values) in &canonical_headers_map {
        if name == "host" {
            continue;
        }
        headers.push((name.clone(), values.join(",")));
    }

    let url = if canonical_query.is_empty() {
        format!(
            "{}://{}{}",
            ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
        )
    } else {
        format!(
            "{}://{}{}?{canonical_query}",
            ctx.parsed.scheme, ctx.parsed.host, ctx.canonical_uri
        )
    };

    Ok(SignedRequest {
        method: params.method,
        url,
        host: ctx.parsed.host,
        amz_date: ctx.amz_date,
        content_sha256,
        signed_headers,
        authorization,
        signature,
        headers,
    })
}

struct ValidatedCredentials<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    region: &'a str,
}

fn validate_credentials<'a>(
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    region: &'a str,
) -> Result<ValidatedCredentials<'a>, PresignError> {
    let ak = access_key_id.trim();
    if ak.is_empty() || secret_access_key.trim().is_empty() {
        return Err(PresignError::InvalidConfig(
            "S3 access key credentials must not be empty".into(),
        ));
    }
    if ak
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return Err(PresignError::InvalidConfig(
            "S3 access key ID contains forbidden control, whitespace, or slash characters".into(),
        ));
    }
    if secret_access_key
        .bytes()
        .any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(PresignError::InvalidConfig(
            "S3 secret access key contains forbidden control characters".into(),
        ));
    }
    if let Some(token) = session_token
        && (token.trim().is_empty()
            || token
                .bytes()
                .any(|b| b < 0x20 || b == 0x7f || b == b'\r' || b == b'\n'))
    {
        return Err(PresignError::InvalidConfig(
            "S3 session token must be non-empty printable ASCII".into(),
        ));
    }
    let reg = region.trim();
    if reg.is_empty()
        || !reg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PresignError::InvalidConfig(
            "S3 region must be non-empty [A-Za-z0-9_-]".into(),
        ));
    }
    Ok(ValidatedCredentials {
        access_key_id: ak,
        secret_access_key,
        session_token,
        region: reg,
    })
}

fn validate_bucket_name(bucket: &str) -> Result<&str, PresignError> {
    let trimmed = bucket.trim();
    if trimmed.is_empty() || trimmed.len() > 63 || trimmed == "." || trimmed == ".." {
        return Err(PresignError::InvalidConfig(
            "S3 bucket name must be 1..=63 safe ASCII characters".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PresignError::InvalidConfig(
            "S3 bucket name contains forbidden characters".into(),
        ));
    }
    Ok(trimmed)
}

fn validate_sigv4_object_key(key: &str) -> Result<&str, PresignError> {
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_LEN {
        return Err(PresignError::BadRequest(format!(
            "object key must be 1..={MAX_OBJECT_KEY_LEN} bytes"
        )));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(PresignError::BadRequest(
            "object key must not start or end with '/'".into(),
        ));
    }
    if key
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#'))
    {
        return Err(PresignError::BadRequest(
            "object key contains forbidden control, backslash, query, or fragment characters"
                .into(),
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(PresignError::BadRequest(
                "object key must not contain empty, '.', or '..' path segments".into(),
            ));
        }
    }
    Ok(key)
}

fn resolve_payload_hash(payload: SigV4Payload<'_>) -> Result<String, PresignError> {
    match payload {
        SigV4Payload::Empty => Ok(EMPTY_PAYLOAD_SHA256_HEX.to_owned()),
        SigV4Payload::Bytes(data) => Ok(sha256_hex(data)),
        SigV4Payload::Sha256Hex(hex) => {
            let digest = Sha256Digest::from_hex(hex)?;
            Ok(digest.to_hex())
        }
        SigV4Payload::UnsignedPayload => Ok("UNSIGNED-PAYLOAD".to_owned()),
    }
}

fn insert_canonical_header(
    map: &mut BTreeMap<String, Vec<String>>,
    name: &str,
    value: &str,
) -> Result<(), PresignError> {
    let normalized_name = name.trim().to_ascii_lowercase();
    if normalized_name.is_empty() || !normalized_name.bytes().all(is_valid_header_name_byte) {
        return Err(PresignError::BadRequest(
            "HTTP header name is empty or contains invalid token characters".into(),
        ));
    }
    if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Err(PresignError::BadRequest(
            "HTTP header value contains forbidden control characters".into(),
        ));
    }
    let normalized_value = collapse_header_whitespace(value);
    map.entry(normalized_name)
        .or_default()
        .push(normalized_value);
    Ok(())
}

fn is_valid_header_name_byte(b: u8) -> bool {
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

fn collapse_header_whitespace(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for ch in value.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn format_canonical_headers(map: &BTreeMap<String, Vec<String>>) -> (String, String) {
    let mut canonical = String::new();
    let mut signed = String::new();
    for (idx, (name, values)) in map.iter().enumerate() {
        if idx > 0 {
            signed.push(';');
        }
        signed.push_str(name);
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(&values.join(","));
        canonical.push('\n');
    }
    (canonical, signed)
}

fn validate_query_component(key: &str, value: &str) -> Result<(), PresignError> {
    if key.is_empty()
        || key.bytes().any(|b| b < 0x20 || b == 0x7f)
        || value.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PresignError::BadRequest(
            "query parameter key must be non-empty and free of control characters".into(),
        ));
    }
    Ok(())
}

fn build_canonical_query_string(params: &[(&str, &str)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|&(k, v)| (uri_encode_component(k), uri_encode_component(v)))
        .collect();
    encoded.sort();
    let mut out = String::new();
    for (idx, (k, v)) in encoded.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

struct ParsedEndpoint {
    scheme: String,
    host: String,
    base_path: String,
}

fn parse_endpoint_url(url: &str) -> Result<ParsedEndpoint, PresignError> {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: must start with http:// or https://".into(),
        ));
    };

    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
    {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: must not contain whitespace, control chars, query, or fragment"
                .into(),
        ));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };

    if authority.contains('@') {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: userinfo credentials are forbidden in endpoint authority"
                .into(),
        ));
    }

    let normalized_host = normalize_authority(scheme, authority)?;

    let base_path = path.trim_matches('/').to_owned();
    if !base_path.is_empty() {
        for seg in base_path.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(PresignError::InvalidConfig(
                    "invalid S3 endpoint URL: base path contains empty or traversal segments"
                        .into(),
                ));
            }
        }
    }

    Ok(ParsedEndpoint {
        scheme: scheme.to_owned(),
        host: normalized_host,
        base_path,
    })
}

fn normalize_authority(scheme: &str, authority: &str) -> Result<String, PresignError> {
    let lower = authority.to_ascii_lowercase();
    if lower.is_empty() {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: missing host".into(),
        ));
    }

    let (host_part, port_opt) = if lower.starts_with('[') {
        let Some(end_bracket) = lower.find(']') else {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: unclosed IPv6 bracket".into(),
            ));
        };
        let host = &lower[..=end_bracket];
        let tail = &lower[end_bracket + 1..];
        if tail.is_empty() {
            (host, None)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            (host, Some(port_str))
        } else {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: invalid authority after IPv6 literal".into(),
            ));
        }
    } else if let Some((h, p)) = lower.rsplit_once(':') {
        if h.contains(':') {
            return Err(PresignError::InvalidConfig(
                "invalid S3 endpoint URL: bracketed IPv6 literal required".into(),
            ));
        }
        (h, Some(p))
    } else {
        (lower.as_str(), None)
    };

    if host_part.is_empty()
        || !host_part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'[' | b']' | b':'))
    {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: invalid host characters".into(),
        ));
    }

    let Some(port_str) = port_opt else {
        return Ok(host_part.to_owned());
    };
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PresignError::InvalidConfig(
            "invalid S3 endpoint URL: invalid port number".into(),
        ));
    }
    let port: u16 = port_str.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
        PresignError::InvalidConfig("invalid S3 endpoint URL: port out of range".into())
    })?;

    let is_default = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    if is_default {
        Ok(host_part.to_owned())
    } else {
        Ok(format!("{host_part}:{port}"))
    }
}

fn redact_query_url(url: &str) -> String {
    match url.split_once('?') {
        Some((prefix, _)) => format!("{prefix}?[REDACTED]"),
        None => url.to_owned(),
    }
}

pub(crate) fn redact_endpoint_for_debug(url: &str) -> String {
    match parse_endpoint_url(url) {
        Ok(parsed) => {
            if parsed.base_path.is_empty() {
                format!("{}://{}", parsed.scheme, parsed.host)
            } else {
                format!("{}://{}/{}", parsed.scheme, parsed.host, parsed.base_path)
            }
        }
        Err(_) => "<invalid-endpoint-redacted>".to_owned(),
    }
}

fn build_canonical_uri(
    host: &str,
    base_path: &str,
    bucket: &str,
    target: SigV4Target<'_>,
    style: S3AddressingStyle,
) -> String {
    let host_without_port = if host.starts_with('[') {
        host.find(']').map_or(host, |i| &host[..=i])
    } else {
        host.split(':').next().unwrap_or(host)
    };

    let use_path_style_bucket = match style {
        S3AddressingStyle::PathStyle => true,
        S3AddressingStyle::VirtualHosted => false,
        S3AddressingStyle::Auto => {
            !bucket.is_empty()
                && base_path.is_empty()
                && !host_without_port.starts_with(&format!("{bucket}."))
                && (host_without_port.ends_with(".r2.cloudflarestorage.com")
                    || host_without_port.starts_with("s3.")
                    || host_without_port == "s3.amazonaws.com")
        }
    };

    let mut segments: Vec<&str> = Vec::new();
    if !base_path.is_empty() {
        segments.push(base_path);
    }
    if use_path_style_bucket && !bucket.is_empty() {
        // Avoid duplicating `/{bucket}` when `base_path` already equals or ends with `bucket`.
        let already_prefixed = base_path == bucket
            || base_path
                .rsplit_once('/')
                .is_some_and(|(_, last)| last == bucket);
        if !already_prefixed {
            segments.push(bucket);
        }
    }
    if let SigV4Target::Object(key) = target {
        segments.push(key);
    }

    let raw_path = if segments.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", segments.join("/"))
    };

    uri_encode_path(&raw_path)
}

/// Formats explicit UNIX epoch seconds (`0..=253_402_300_799`) as
/// `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC.
pub fn format_amz_timestamps_unix(now_unix_secs: i64) -> Result<(String, String), PresignError> {
    let secs = u64::try_from(now_unix_secs)
        .map_err(|_| PresignError::InvalidConfig("system clock is before UNIX_EPOCH".into()))?;
    let dt = CivilDateTime::constant(1970, 1, 1, 0, 0, 0, 0)
        .checked_add(Duration::from_secs(secs))
        .map_err(|_| {
            PresignError::InvalidConfig(
                "timestamp exceeds maximum supported 4-digit UTC year (9999)".into(),
            )
        })?;
    let amz_date = dt.strftime("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = amz_date[..8].to_owned();
    Ok((date_stamp, amz_date))
}

fn derive_signing_key(secret_key: &str, date_stamp: &str, region: &str, service: &str) -> [u8; 32] {
    let mut k_secret = Vec::with_capacity(4 + secret_key.len());
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key.as_bytes());

    let k_date = hmac_sha256(&k_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// RFC 3986 percent-encoding for AWS SigV4 query components (encodes `/`).
#[must_use]
pub fn uri_encode_component(input: &str) -> String {
    utf8_percent_encode(input, AWS_SIGV4_COMPONENT).to_string()
}

/// RFC 3986 percent-encoding for AWS SigV4 canonical URI paths (preserves `/`).
#[must_use]
pub fn uri_encode_path(input: &str) -> String {
    utf8_percent_encode(input, AWS_SIGV4_PATH).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const AWS_AK: &str = "AKIAIOSFODNN7EXAMPLE";
    const AWS_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    // 2013-05-24T00:00:00Z
    const AWS_2013_05_24_TS: i64 = 1_369_353_600;
    // 9999-12-31T23:59:59Z
    const MAX_UNIX_SECS: i64 = 253_402_300_799;

    #[test]
    fn safe_path_segment_rejects_traversal_and_special_chars() {
        assert!(validate_safe_path_segment("session_id", "sess-100_ok").is_ok());
        assert!(matches!(
            validate_safe_path_segment("session_id", ""),
            Err(PresignError::BadRequest(_))
        ));
        assert!(matches!(
            validate_safe_path_segment("session_id", "../secret"),
            Err(PresignError::BadRequest(_))
        ));
        assert!(validate_safe_path_segment("highlight_id", "a/b").is_err());
        assert!(validate_safe_path_segment("highlight_id", "a\\b").is_err());
        assert!(validate_safe_path_segment("highlight_id", "has space").is_err());
        assert!(validate_safe_path_segment("highlight_id", &"a".repeat(65)).is_err());
    }

    #[test]
    fn utc_timestamp_formatting_handles_leap_years_and_boundaries() {
        assert!(matches!(
            format_amz_timestamps_unix(-1),
            Err(PresignError::InvalidConfig(_))
        ));
        assert!(matches!(
            format_amz_timestamps_unix(MAX_UNIX_SECS + 1),
            Err(PresignError::InvalidConfig(_))
        ));
        assert_eq!(
            format_amz_timestamps_unix(0).unwrap(),
            ("19700101".to_owned(), "19700101T000000Z".to_owned())
        );
        // 2000-02-29T00:00:00Z (century leap year)
        assert_eq!(
            format_amz_timestamps_unix(951_782_400).unwrap(),
            ("20000229".to_owned(), "20000229T000000Z".to_owned())
        );
        // 2024-02-29T23:59:59Z (leap year end of day)
        assert_eq!(
            format_amz_timestamps_unix(1_709_251_199).unwrap(),
            ("20240229".to_owned(), "20240229T235959Z".to_owned())
        );
        // 2023-03-01T00:00:00Z (non-leap year)
        assert_eq!(
            format_amz_timestamps_unix(1_677_628_800).unwrap(),
            ("20230301".to_owned(), "20230301T000000Z".to_owned())
        );
        // 9999-12-31T23:59:59Z (exact upper 4-digit UTC boundary)
        assert_eq!(
            format_amz_timestamps_unix(MAX_UNIX_SECS).unwrap(),
            ("99991231".to_owned(), "99991231T235959Z".to_owned())
        );
    }

    #[test]
    fn presign_put_produces_deterministic_aws_sigv4_query() {
        let params = PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://oss.example.com",
            bucket: "media-bucket",
            object_key: "sessions/sess-100/highlights/hl-0001.mp4",
            region: "auto",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("video/mp4"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 900,
            now_unix_secs: 1_709_251_199,
        };

        let dbg = format!("{params:?}");
        assert!(!dbg.contains(AWS_SK));
        assert!(!dbg.contains(AWS_AK));

        let url1 = presign_url_unix(&params).unwrap();
        let url2 = presign_url_unix(&params).unwrap();
        assert_eq!(url1, url2);

        let raw = url1.expose_url();
        assert!(
            raw.starts_with("https://oss.example.com/sessions/sess-100/highlights/hl-0001.mp4?")
        );
        assert!(raw.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(raw.contains(
            "X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20240229%2Fauto%2Fs3%2Faws4_request"
        ));
        assert!(raw.contains("X-Amz-Date=20240229T235959Z"));
        assert!(raw.contains("X-Amz-Expires=900"));
        assert!(raw.contains("X-Amz-SignedHeaders=content-type%3Bhost"));

        let sig = raw
            .split("X-Amz-Signature=")
            .nth(1)
            .expect("signature parameter present");
        assert_eq!(sig.len(), 64);
        assert!(sig.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
    }

    #[test]
    fn presign_put_handles_r2_auto_path_style_and_validation_errors() {
        let fixed_ts = 1_709_251_199;

        let prefixed = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://acct.r2.cloudflarestorage.com/media-bucket",
            bucket: "media-bucket",
            object_key: "sessions/s1/highlights/hl-0001.jpg",
            region: "auto",
            access_key_id: "AKIA_TEST",
            secret_access_key: "SECRET_TEST",
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("image/jpeg"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 900,
            now_unix_secs: fixed_ts,
        })
        .unwrap();
        assert!(prefixed.expose_url().starts_with(
            "https://acct.r2.cloudflarestorage.com/media-bucket/sessions/s1/highlights/hl-0001.jpg?"
        ));

        let bare_r2 = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://acct.r2.cloudflarestorage.com",
            bucket: "media-bucket",
            object_key: "sessions/s1/highlights/hl-0001.jpg",
            region: "auto",
            access_key_id: "AKIA_TEST",
            secret_access_key: "SECRET_TEST",
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("image/jpeg"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 900,
            now_unix_secs: fixed_ts,
        })
        .unwrap();
        assert_eq!(prefixed, bare_r2);

        assert!(matches!(
            presign_url_unix(&PresignRequestUnixParams {
                method: SigV4Method::Put,
                endpoint_base_url: "https://oss.example.com",
                bucket: "b",
                object_key: "k",
                region: "auto",
                access_key_id: "",
                secret_access_key: "secret",
                session_token: None,
                addressing_style: S3AddressingStyle::Auto,
                content_type: Some("application/octet-stream"),
                extra_headers: &[],
                extra_query_params: &[],
                expires_in_secs: 60,
                now_unix_secs: fixed_ts,
            }),
            Err(PresignError::InvalidConfig(_))
        ));

        assert!(matches!(
            presign_url_unix(&PresignRequestUnixParams {
                method: SigV4Method::Put,
                endpoint_base_url: "https://oss.example.com",
                bucket: "b",
                object_key: "k",
                region: "auto",
                access_key_id: "ak",
                secret_access_key: "secret",
                session_token: None,
                addressing_style: S3AddressingStyle::Auto,
                content_type: Some("application/octet-stream"),
                extra_headers: &[],
                extra_query_params: &[],
                expires_in_secs: 0,
                now_unix_secs: fixed_ts,
            }),
            Err(PresignError::BadRequest(_))
        ));

        assert!(matches!(
            presign_url_unix(&PresignRequestUnixParams {
                method: SigV4Method::Put,
                endpoint_base_url: "https://oss.example.com",
                bucket: "b",
                object_key: "k",
                region: "auto",
                access_key_id: "ak",
                secret_access_key: "secret",
                session_token: None,
                addressing_style: S3AddressingStyle::Auto,
                content_type: Some("application/octet-stream"),
                extra_headers: &[],
                extra_query_params: &[],
                expires_in_secs: MAX_PRESIGN_EXPIRES_SECS + 1,
                now_unix_secs: fixed_ts,
            }),
            Err(PresignError::BadRequest(_))
        ));
    }

    #[test]
    fn aws_official_sigv4_presigned_get_vector() {
        // AWS S3 API Reference: "Example: GET Object" (Query Parameters Authentication)
        let presigned = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 86_400,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();

        let expected = "https://examplebucket.s3.amazonaws.com/test.txt\
            ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
            &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
            &X-Amz-Date=20130524T000000Z\
            &X-Amz-Expires=86400\
            &X-Amz-SignedHeaders=host\
            &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        assert_eq!(presigned.expose_url(), expected);
    }

    #[test]
    fn aws_official_sigv4_header_signed_get_put_and_bucket_vectors() {
        // 1. AWS Official Example: GET Object with Range header
        let get_signed = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("test.txt"),
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[],
            extra_headers: &[("Range", "bytes=0-9")],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            get_signed.signature(),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            get_signed.signed_headers(),
            "host;range;x-amz-content-sha256;x-amz-date"
        );

        // 2. AWS Official Example: PUT Object with `$` in key, payload hash, Date & storage-class
        let put_signed = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("test$file.text"),
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[],
            extra_headers: &[
                ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            payload: SigV4Payload::Bytes(b"Welcome to Amazon S3."),
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            put_signed.url(),
            "https://examplebucket.s3.amazonaws.com/test%24file.text"
        );
        assert_eq!(
            put_signed.content_sha256(),
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        assert_eq!(
            put_signed.signature(),
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );

        // 3. AWS Official Example: GET Bucket Lifecycle (`?lifecycle=`)
        let lifecycle_signed = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Bucket,
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[("lifecycle", "")],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            lifecycle_signed.signature(),
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
        );

        // 4. AWS Official Example: GET Bucket List Objects (unsorted query params -> sorted)
        let list_signed = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Bucket,
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[("prefix", "J"), ("max-keys", "2")],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            list_signed.url(),
            "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J"
        );
        assert_eq!(
            list_signed.signature(),
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );
    }

    #[test]
    fn independent_fixed_vectors_for_put_head_delete_presign_and_header_signing() {
        // Independently derived from AWS SigV4 specification for PUT/HEAD/DELETE.
        let put_pre = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "uploads/obj.bin",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            content_type: Some("application/octet-stream"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 3600,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert!(put_pre.expose_url().ends_with(
            "&X-Amz-Signature=992810961879ba32f6dfc195689dbdc255e638010b0f7dacd602d98869717288"
        ));

        let head_pre = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Head,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 600,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert!(head_pre.expose_url().ends_with(
            "&X-Amz-Signature=d6b38836ffa0eb3625223a858e5771c59ce17ae835d106fa4ce3650c96504df0"
        ));

        let del_pre = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Delete,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 300,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert!(del_pre.expose_url().ends_with(
            "&X-Amz-Signature=1d101a20982ed26de656b49384a6346ec323d0e26924b2bf56f2a636c5ea20d7"
        ));

        let head_hdr = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Head,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("test.txt"),
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            head_hdr.signature(),
            "69463d8f0bf59cfd12d6fc9f45cd84a5323d7bf3c5bd316736a2f8e50c8959a7"
        );

        let del_hdr = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Delete,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("test.txt"),
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            del_hdr.signature(),
            "6c438fd8462d72c52c853c21024341c13138927b9fa4d2863a4f639bc99f25fe"
        );
    }

    #[test]
    fn object_key_and_content_addressed_key_validate_strictly() {
        let abc_hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let digest = Sha256Digest::of_bytes(b"abc");
        assert_eq!(digest.to_hex(), abc_hex);
        assert_eq!(Sha256Digest::from_hex(abc_hex).unwrap(), digest);

        let key = content_addressed_key("blobs/v1", abc_hex).unwrap();
        assert_eq!(key.as_str(), format!("blobs/v1/ba/78/{abc_hex}"));
        assert_eq!(key.content_addressed_digest().unwrap(), digest);

        let unprefixed = content_addressed_key("", abc_hex).unwrap();
        assert_eq!(unprefixed.as_str(), format!("ba/78/{abc_hex}"));
        assert_eq!(unprefixed.content_addressed_digest().unwrap(), digest);

        // Reject uppercase hex, bad shard, traversal, empty, leading/trailing slash, dotfiles
        assert!(Sha256Digest::from_hex(&abc_hex.to_ascii_uppercase()).is_err());
        assert!(content_addressed_key("../escape", abc_hex).is_err());
        assert!(content_addressed_key("/leading", abc_hex).is_err());
        assert!(content_addressed_key("trailing/", abc_hex).is_err());

        for bad_key in [
            "",
            "/",
            "/abs/path",
            "trailing/",
            "a//b",
            ".",
            "..",
            "../etc/passwd",
            "a/../b",
            "a/./b",
            "a\\b",
            ".hidden",
            "dir/.svrkit-tmp-1.tmp",
            "has space/file",
            "ctrl\nchar",
            "has?query",
            "has#frag",
        ] {
            assert!(
                ObjectKey::parse(bad_key).is_err(),
                "expected ObjectKey::parse to reject `{bad_key}`"
            );
        }

        // Mismatched shard prefix rejected by `content_addressed_digest`
        let bad_shard = ObjectKey::parse(&format!("ff/00/{abc_hex}")).unwrap();
        assert!(bad_shard.content_addressed_digest().is_err());
    }

    #[test]
    fn byte_range_and_content_range_enforce_strict_bounds() {
        let r = ByteRange::new(10, 19).unwrap();
        assert_eq!(r.len(), 10);
        assert_eq!(r.to_http_header(), "bytes=10-19");
        assert_eq!(r.validate_max_bytes(10).unwrap(), 10);
        assert!(matches!(
            r.validate_max_bytes(9),
            Err(RangeError::ExceedsMaxBytes {
                len: 10,
                max_bytes: 9
            })
        ));

        assert_eq!(ByteRange::from_offset_len(10, 10).unwrap(), r);
        assert!(matches!(
            ByteRange::from_offset_len(0, 0),
            Err(RangeError::Empty)
        ));
        assert!(matches!(
            ByteRange::new(20, 10),
            Err(RangeError::Inverted {
                start: 20,
                end_inclusive: 10
            })
        ));
        assert!(matches!(
            ByteRange::new(0, u64::MAX),
            Err(RangeError::Overflow)
        ));
        assert!(matches!(
            ByteRange::from_offset_len(u64::MAX, 2),
            Err(RangeError::Overflow)
        ));

        assert_eq!(
            parse_content_range("bytes 2-5/10").unwrap(),
            ContentRange::Bytes {
                start: 2,
                end_inclusive: 5,
                total_len: 10
            }
        );
        assert_eq!(
            parse_content_range("bytes */10").unwrap(),
            ContentRange::Unsatisfied { total_len: 10 }
        );
        for bad in [
            "items 0-1/10",
            "bytes 0-1/*",
            "bytes 5-2/10",
            "bytes 0-10/10",
            "bytes 0-1",
            "bytes -5/10",
            "bytes 0-1/abc",
        ] {
            assert!(
                parse_content_range(bad).is_err(),
                "expected parse_content_range to reject `{bad}`"
            );
        }
    }

    #[test]
    fn debug_and_errors_redact_secrets_signatures_and_sensitive_urls() {
        let secret = "SUPER_SECRET_KEY_VALUE_999";
        let token = "SECRET_SESSION_TOKEN_888";
        let ak = "AKIA_SENSITIVE_ACCESS_KEY";

        let bad_endpoint_params = PresignRequestUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://user:pass@evil.example.com?leak=1",
            bucket: "b",
            object_key: "k",
            region: "us-east-1",
            access_key_id: ak,
            secret_access_key: secret,
            session_token: Some(token),
            addressing_style: S3AddressingStyle::Auto,
            content_type: Some("application/octet-stream"),
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 60,
            now_unix_secs: AWS_2013_05_24_TS,
        };
        let dbg = format!("{bad_endpoint_params:?}");
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains(token));
        assert!(!dbg.contains(ak));
        assert!(!dbg.contains("pass"));
        assert!(!dbg.contains("leak=1"));

        let err = presign_url_unix(&bad_endpoint_params).unwrap_err();
        let err_str = format!("{err} | {err:?}");
        assert!(!err_str.contains("pass"));
        assert!(!err_str.contains("leak=1"));
        assert!(!err_str.contains(secret));
        assert!(!err_str.contains(token));

        let req_params = PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: ak,
            secret_access_key: secret,
            session_token: Some(token),
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 60,
            now_unix_secs: AWS_2013_05_24_TS,
        };
        let req_dbg = format!("{req_params:?}");
        assert!(!req_dbg.contains(secret));
        assert!(!req_dbg.contains(token));
        assert!(!req_dbg.contains(ak));

        let presigned = presign_url_unix(&req_params).unwrap();
        let p_dbg = format!("{presigned:?}");
        let p_disp = format!("{presigned}");
        for text in [&p_dbg, &p_disp] {
            assert!(!text.contains(ak));
            assert!(!text.contains(token));
            assert!(!text.contains("X-Amz-Signature="));
            assert!(text.contains("[REDACTED]"));
        }

        let signed = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Head,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("test.txt"),
            region: "us-east-1",
            access_key_id: ak,
            secret_access_key: secret,
            session_token: Some(token),
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[("versionId", "secret-ver")],
            extra_headers: &[],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        let s_dbg = format!("{signed:?}");
        assert!(!s_dbg.contains(signed.signature()));
        assert!(!s_dbg.contains(ak));
        assert!(!s_dbg.contains(token));
        assert!(!s_dbg.contains("secret-ver"));
    }

    #[test]
    fn sigv4_rejects_path_traversal_header_injection_and_bad_endpoints() {
        for bad_key in [
            "", "/a", "a/", "a//b", "../a", "a/../b", "a/./b", "a\\b", "a?x=1", "a#frag",
        ] {
            let res = presign_url_unix(&PresignRequestUnixParams {
                method: SigV4Method::Get,
                endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
                bucket: "examplebucket",
                object_key: bad_key,
                region: "us-east-1",
                access_key_id: AWS_AK,
                secret_access_key: AWS_SK,
                session_token: None,
                addressing_style: S3AddressingStyle::Auto,
                content_type: None,
                extra_headers: &[],
                extra_query_params: &[],
                expires_in_secs: 60,
                now_unix_secs: AWS_2013_05_24_TS,
            });
            assert!(res.is_err(), "must reject bad key `{bad_key}`");
        }

        // Header injection CR/LF rejected
        let inj = sign_headers_unix(&SignHeadersUnixParams {
            method: SigV4Method::Put,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            target: SigV4Target::Object("ok.bin"),
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: None,
            addressing_style: S3AddressingStyle::VirtualHosted,
            query_params: &[],
            extra_headers: &[("x-custom", "good\r\nEvil: injected")],
            payload: SigV4Payload::Empty,
            now_unix_secs: AWS_2013_05_24_TS,
        });
        assert!(inj.is_err());

        // Bad endpoints rejected
        for bad_url in [
            "ftp://example.com",
            "https://user:pass@example.com",
            "https://example.com?foo=bar",
            "https://example.com#frag",
            "https://example.com/a/../b",
            "https://example.com:0",
            "https://example.com:99999",
            "https://",
        ] {
            assert!(
                parse_endpoint_url(bad_url).is_err(),
                "must reject endpoint `{bad_url}`"
            );
        }
    }

    #[test]
    fn presign_preserves_encoded_query_sort_duplicate_headers_and_session_token() {
        // AWS SigV4 requires sorting query params AFTER percent-encoding:
        // "a/b" -> "a%2Fb" ('%'=0x25) sorts before "a-b" ('-'=0x2D),
        // whereas pre-encoding ASCII sort would place "a-b" before "a/b".
        let url = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: Some("oej5cie4uctureturdtuc5dctd"),
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[("X-Custom", "  a\t b "), ("x-custom", "c")],
            extra_query_params: &[("a-b", "1"), ("a/b", "2"), ("dup", "z"), ("dup", "a")],
            expires_in_secs: 86_400,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        let raw = url.expose_url();
        let pos_encoded_slash = raw.find("a%2Fb=2").expect("a%2Fb present");
        let pos_hyphen = raw.find("a-b=1").expect("a-b present");
        assert!(
            pos_encoded_slash < pos_hyphen,
            "query params must sort after RFC 3986 encoding: {raw}"
        );
        assert!(raw.contains("dup=a&dup=z"));
        assert!(raw.contains("X-Amz-Security-Token=oej5cie4uctureturdtuc5dctd"));
        assert!(raw.contains("X-Amz-SignedHeaders=host%3Bx-custom"));

        // Verify AWS reference session-token presigned GET vector matches byte-for-byte.
        let tok_url = presign_url_unix(&PresignRequestUnixParams {
            method: SigV4Method::Get,
            endpoint_base_url: "https://examplebucket.s3.amazonaws.com",
            bucket: "examplebucket",
            object_key: "test.txt",
            region: "us-east-1",
            access_key_id: AWS_AK,
            secret_access_key: AWS_SK,
            session_token: Some("oej5cie4uctureturdtuc5dctd"),
            addressing_style: S3AddressingStyle::Auto,
            content_type: None,
            extra_headers: &[],
            extra_query_params: &[],
            expires_in_secs: 86_400,
            now_unix_secs: AWS_2013_05_24_TS,
        })
        .unwrap();
        assert_eq!(
            tok_url.expose_url(),
            "https://examplebucket.s3.amazonaws.com/test.txt\
            ?X-Amz-Algorithm=AWS4-HMAC-SHA256\
            &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
            &X-Amz-Date=20130524T000000Z\
            &X-Amz-Expires=86400\
            &X-Amz-Security-Token=oej5cie4uctureturdtuc5dctd\
            &X-Amz-SignedHeaders=host\
            &X-Amz-Signature=bf77b83a7135594046c90a7e7e10cf1a4c8f8ecc1d541d0f42bea6b7670870c7"
        );
    }
}

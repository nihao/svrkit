//! Validated SHA-256 digests, traversal-safe relative object keys, and sharded content-addressed
//! key builders.

use std::fmt;

use svrkit_core::crypto::{constant_time_eq, hex_lower, sha256};

use crate::sigv4::PresignError;

/// Maximum length of a validated object-key path segment (`validate_safe_path_segment`).
pub const MAX_SAFE_SEGMENT_LEN: usize = 64;

/// Maximum byte length of a validated [`ObjectKey`] (matches S3's 1024-byte key ceiling).
pub const MAX_OBJECT_KEY_LEN: usize = 1024;

/// Maximum byte length of a single [`ObjectKey`] path segment (POSIX filename ceiling).
pub const MAX_OBJECT_KEY_SEGMENT_LEN: usize = 255;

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
        let (pairs, _) = raw.as_chunks::<2>();
        for (slot, &[hi_b, lo_b]) in out.iter_mut().zip(pairs) {
            let hi = decode_lower_hex_nibble(hi_b)?;
            let lo = decode_lower_hex_nibble(lo_b)?;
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
            let Some(&first) = bytes.first() else {
                return Err(PresignError::BadRequest(format!(
                    "object key segment must be 1..={MAX_OBJECT_KEY_SEGMENT_LEN} ASCII bytes"
                )));
            };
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
        let [.., h0, h1, hex] = parts.as_slice() else {
            return Err(PresignError::BadRequest(
                "content-addressed key must have at least 3 sharded segments (<h0>/<h1>/<sha256>)"
                    .into(),
            ));
        };
        let digest = Sha256Digest::from_hex(hex)?;
        if *h0 != &hex[0..2] || *h1 != &hex[2..4] {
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

/// Validated, traversal-safe relative prefix used for [`crate::ObjectStorage::list_prefix`].
///
/// Guarantees:
/// - Empty (`""`, listing from bucket/root) or `1..=1024` ASCII bytes.
/// - No leading `/` and no empty (`//`) segments; an optional trailing `/` is permitted to
///   restrict listing to a logical directory prefix.
/// - Every non-empty `/`-separated segment is `1..=255` ASCII bytes, starts with `[A-Za-z0-9_-]`
///   (forbidding `.`, `..`, and dot-prefixed hidden/temp files), and contains only
///   `[A-Za-z0-9._-]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectPrefix(String);

impl ObjectPrefix {
    /// Returns an empty prefix matching all objects under the storage root/bucket.
    #[must_use]
    pub const fn root() -> Self {
        Self(String::new())
    }

    /// Parses and validates a relative object listing prefix.
    pub fn parse(raw: &str) -> Result<Self, PresignError> {
        if raw.is_empty() {
            return Ok(Self::root());
        }
        if raw.len() > MAX_OBJECT_KEY_LEN {
            return Err(PresignError::BadRequest(format!(
                "object prefix must be at most {MAX_OBJECT_KEY_LEN} ASCII bytes"
            )));
        }
        if raw.starts_with('/') {
            return Err(PresignError::BadRequest(
                "object prefix must not start with '/'".into(),
            ));
        }
        let body = raw.strip_suffix('/').unwrap_or(raw);
        if body.is_empty() {
            return Err(PresignError::BadRequest(
                "object prefix must not be '/'".into(),
            ));
        }
        // Validate every non-empty segment using the same strict rules as ObjectKey.
        let _ = ObjectKey::parse(body)?;
        Ok(Self(raw.to_owned()))
    }

    /// Returns `true` when this prefix matches the root/bucket (empty string).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns the validated prefix string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ObjectPrefix {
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

//! Overflow-checked HTTP byte ranges (`Range: bytes=...`) and strict `Content-Range` parsing.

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

impl From<RangeError> for svrkit_core::ApplicationError {
    fn from(err: RangeError) -> Self {
        Self::bad_request("INVALID_BYTE_RANGE", "Invalid byte range").with_detail(err.to_string())
    }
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
    pub fn try_new(start: u64, end_inclusive: u64) -> Result<Self, RangeError> {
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
        Self::try_new(offset, end_inclusive)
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

    let _ = ByteRange::try_new(start, end_inclusive)?;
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

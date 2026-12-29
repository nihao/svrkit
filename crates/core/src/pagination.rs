//! Dual-track pagination pure kernel: keyset/cursor pages (`CursorPage<T, C>`), non-zero overflow-safe
//! `PageLimit`, 1-based offset grid pages (`NumberedPage<T>`), and bounded RFC 4648 Base64URL JSON
//! cursor codecs.

use core::num::NonZeroU32;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};

use crate::crypto::{base64url_decode, base64url_encode};
use crate::error::ApplicationError;

/// Default page size used by [`PageLimit::DEFAULT`].
pub const DEFAULT_PAGE_LIMIT: usize = 50;

/// Default upper bound enforced by [`PageLimit::try_new`] and [`PageLimit`] deserialization.
pub const DEFAULT_MAX_PAGE_LIMIT: usize = 200;

/// Hard ceiling for any configured maximum page limit so `limit + 1` never overflows `usize`,
/// `u32`, or `i64` on 32-bit or 64-bit targets.
pub const MAX_PAGE_LIMIT_CEILING: usize = i32::MAX as usize;

/// Recommended maximum encoded byte length for Base64URL JSON cursors.
pub const DEFAULT_MAX_CURSOR_BYTES: usize = 1024;

/// Keyset/cursor page returned by read queries (Dual-Track Mode A).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct CursorPage<T, C> {
    pub items: Vec<T>,
    pub next_cursor: Option<C>,
}

impl<T, C> CursorPage<T, C> {
    /// Returns an empty page with `next_cursor: None`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            items: Vec::new(),
            next_cursor: None,
        }
    }

    /// Creates a page from explicit `items` and `next_cursor`.
    #[must_use]
    pub const fn new(items: Vec<T>, next_cursor: Option<C>) -> Self {
        Self { items, next_cursor }
    }
}

/// 1-based numbered grid page with total count and overflow-safe total pages (Dual-Track Mode B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct NumberedPage<T> {
    pub items: Vec<T>,
    pub page: u64,
    pub page_size: u64,
    pub total_count: u64,
    pub total_pages: u64,
}

impl<T> NumberedPage<T> {
    /// Constructs a [`NumberedPage`], clamping `page` and `page_size` to at least `1` and computing
    /// `total_pages` without overflow even when `total_count == u64::MAX`.
    #[must_use]
    pub const fn new(items: Vec<T>, page: u64, page_size: u64, total_count: u64) -> Self {
        let safe_page = if page == 0 { 1 } else { page };
        let safe_size = if page_size == 0 { 1 } else { page_size };
        let total_pages = total_count.div_ceil(safe_size);
        Self {
            items,
            page: safe_page,
            page_size: safe_size,
            total_count,
            total_pages,
        }
    }

    /// Computes a checked 0-based row offset `(page - 1) * page_size`, returning `None` on
    /// zero `page`/`page_size` or `u64` overflow.
    #[must_use]
    pub const fn checked_offset(page: u64, page_size: u64) -> Option<u64> {
        if page == 0 || page_size == 0 {
            return None;
        }
        (page - 1).checked_mul(page_size)
    }

    /// Computes a checked 0-based row offset fitting in `i64` for SQL `OFFSET` bindings.
    #[must_use]
    pub fn checked_offset_i64(page: u64, page_size: u64) -> Option<i64> {
        Self::checked_offset(page, page_size).and_then(|offset| i64::try_from(offset).ok())
    }
}

/// Error returned when constructing a [`PageLimit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PageLimitError {
    #[error("page limit must be between 1 and {max}, got {actual}")]
    OutOfRange { max: usize, actual: usize },
    #[error("configured max page limit must be between 1 and {ceiling}, got {max}")]
    InvalidMax { max: usize, ceiling: usize },
}

impl From<PageLimitError> for ApplicationError {
    fn from(err: PageLimitError) -> Self {
        Self::bad_request("INVALID_PAGE_LIMIT", "Invalid pagination limit")
            .with_detail(err.to_string())
    }
}

/// Validated non-zero page limit whose lookahead `fetch_limit()` (`limit + 1`) never overflows.
///
/// # Examples
///
/// ```
/// use svrkit_core::{CursorPage, PageLimit};
///
/// let limit = PageLimit::try_new(2).expect("valid limit");
/// assert_eq!(limit.fetch_limit(), 3);
///
/// let page = limit.paginate(vec![10, 20, 30], |last| format!("id:{last}"));
/// assert_eq!(
///     page,
///     CursorPage {
///         items: vec![10, 20],
///         next_cursor: Some("id:20".to_owned()),
///     }
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageLimit(NonZeroU32);

#[cfg(feature = "utoipa")]
impl utoipa::PartialSchema for PageLimit {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::ObjectBuilder::new()
            .schema_type(utoipa::openapi::schema::SchemaType::Type(
                utoipa::openapi::Type::Integer,
            ))
            .format(Some(utoipa::openapi::SchemaFormat::KnownFormat(
                utoipa::openapi::KnownFormat::Int32,
            )))
            .minimum(Some(1))
            .maximum(Some(DEFAULT_MAX_PAGE_LIMIT))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::ToSchema for PageLimit {}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for PageLimit {
    fn is_referenceable() -> bool {
        false
    }

    fn schema_name() -> String {
        "PageLimit".to_owned()
    }

    fn json_schema(_gen: &mut schemars::r#gen::SchemaGenerator) -> schemars::schema::Schema {
        let mut obj = schemars::schema::SchemaObject {
            instance_type: Some(schemars::schema::InstanceType::Integer.into()),
            format: Some("uint32".to_owned()),
            ..Default::default()
        };
        let num = obj.number();
        num.minimum = Some(1.0);
        num.maximum = Some(DEFAULT_MAX_PAGE_LIMIT as f64);
        schemars::schema::Schema::Object(obj)
    }
}

impl PageLimit {
    /// Default page limit (`50`).
    pub const DEFAULT: Self = match NonZeroU32::new(DEFAULT_PAGE_LIMIT as u32) {
        Some(v) => Self(v),
        None => unreachable!(),
    };

    /// Default maximum page limit (`200`).
    pub const DEFAULT_MAX: usize = DEFAULT_MAX_PAGE_LIMIT;

    /// Creates a [`PageLimit`] validated against `1..=DEFAULT_MAX` (`200`).
    pub fn try_new(value: usize) -> Result<Self, PageLimitError> {
        Self::try_new_with_max(value, Self::DEFAULT_MAX)
    }

    /// Creates a [`PageLimit`] validated against `1..=max` where `1 <= max <= MAX_PAGE_LIMIT_CEILING`.
    pub fn try_new_with_max(value: usize, max: usize) -> Result<Self, PageLimitError> {
        if max == 0 || max > MAX_PAGE_LIMIT_CEILING {
            return Err(PageLimitError::InvalidMax {
                max,
                ceiling: MAX_PAGE_LIMIT_CEILING,
            });
        }
        if value == 0 || value > max {
            return Err(PageLimitError::OutOfRange { max, actual: value });
        }
        let Ok(raw) = u32::try_from(value) else {
            return Err(PageLimitError::OutOfRange { max, actual: value });
        };
        match NonZeroU32::new(raw) {
            Some(nz) => Ok(Self(nz)),
            None => Err(PageLimitError::OutOfRange { max, actual: value }),
        }
    }

    /// Resolves an optional caller-supplied limit using `default` when `None`, bounded by `max`.
    pub fn resolve(
        requested: Option<usize>,
        default: usize,
        max: usize,
    ) -> Result<Self, PageLimitError> {
        Self::try_new_with_max(requested.unwrap_or(default), max)
    }

    /// Returns the guaranteed non-zero page size.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0.get() as usize
    }

    /// Returns the non-zero `u32` representation.
    #[must_use]
    pub const fn as_non_zero(self) -> NonZeroU32 {
        self.0
    }

    /// Returns `limit + 1` for lookahead queries without risk of integer overflow.
    #[must_use]
    pub const fn fetch_limit(self) -> usize {
        (self.0.get() as usize) + 1
    }

    /// Returns `(limit + 1) as i64` for SQL `LIMIT $n` bindings without risk of overflow.
    #[must_use]
    pub const fn fetch_limit_i64(self) -> i64 {
        (self.0.get() as i64) + 1
    }

    /// Truncates lookahead `rows` to `self.get()` and derives `next_cursor` from the last retained
    /// element when `rows.len() > self.get()`.
    #[must_use]
    pub fn paginate<T, C>(
        self,
        mut rows: Vec<T>,
        cursor_of: impl FnOnce(&T) -> C,
    ) -> CursorPage<T, C> {
        let has_more = rows.len() > self.get();
        if has_more {
            rows.truncate(self.get());
        }
        let next_cursor = if has_more {
            rows.last().map(cursor_of)
        } else {
            None
        };
        CursorPage {
            items: rows,
            next_cursor,
        }
    }

    /// Fallible variant of [`PageLimit::paginate`] for bounded cursor encoders returning `Result`.
    pub fn try_paginate<T, C, E>(
        self,
        mut rows: Vec<T>,
        cursor_of: impl FnOnce(&T) -> Result<C, E>,
    ) -> Result<CursorPage<T, C>, E> {
        let has_more = rows.len() > self.get();
        if has_more {
            rows.truncate(self.get());
        }
        let next_cursor = if has_more {
            rows.last().map(cursor_of).transpose()?
        } else {
            None
        };
        Ok(CursorPage {
            items: rows,
            next_cursor,
        })
    }
}

impl Default for PageLimit {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl TryFrom<u16> for PageLimit {
    type Error = PageLimitError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        Self::try_new(usize::from(value))
    }
}

impl TryFrom<u32> for PageLimit {
    type Error = PageLimitError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        let Ok(as_usize) = usize::try_from(value) else {
            return Err(PageLimitError::OutOfRange {
                max: Self::DEFAULT_MAX,
                actual: usize::MAX,
            });
        };
        Self::try_new(as_usize)
    }
}

impl TryFrom<usize> for PageLimit {
    type Error = PageLimitError;

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

impl From<PageLimit> for usize {
    fn from(limit: PageLimit) -> Self {
        limit.get()
    }
}

impl From<PageLimit> for u32 {
    fn from(limit: PageLimit) -> Self {
        limit.0.get()
    }
}

impl From<PageLimit> for i64 {
    fn from(limit: PageLimit) -> Self {
        i64::from(limit.0.get())
    }
}

impl Serialize for PageLimit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.get() as u64)
    }
}

impl<'de> Deserialize<'de> for PageLimit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = usize::deserialize(deserializer)?;
        Self::try_new(raw).map_err(serde::de::Error::custom)
    }
}

/// Error returned when encoding or decoding a bounded Base64URL JSON cursor.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CursorError {
    #[error("cursor must not be empty")]
    Empty,
    #[error("cursor length {len} exceeds maximum {max} bytes")]
    TooLong { len: usize, max: usize },
    #[error("cursor is not valid unpadded URL-safe Base64")]
    InvalidBase64,
    #[error("cursor payload is not valid JSON")]
    InvalidJson,
    #[error("failed to encode cursor payload")]
    EncodeFailed,
}

impl From<CursorError> for ApplicationError {
    fn from(err: CursorError) -> Self {
        match err {
            CursorError::EncodeFailed => {
                Self::internal("CURSOR_ENCODE_FAILED", "Failed to encode pagination cursor")
            }
            other => Self::bad_request("INVALID_CURSOR", "Invalid pagination cursor")
                .with_detail(other.to_string()),
        }
    }
}

/// Encodes `value` as JSON wrapped in strict RFC 4648 unpadded URL-safe Base64.
pub fn encode_json_cursor<T: Serialize>(value: &T) -> Result<String, CursorError> {
    let bytes = serde_json::to_vec(value).map_err(|_| CursorError::EncodeFailed)?;
    Ok(base64url_encode(&bytes))
}

/// Encodes `value` as a Base64URL JSON cursor and enforces `encoded.len() <= max_encoded_len`.
pub fn encode_bounded_json_cursor<T: Serialize>(
    value: &T,
    max_encoded_len: usize,
) -> Result<String, CursorError> {
    let encoded = encode_json_cursor(value)?;
    if encoded.len() > max_encoded_len {
        return Err(CursorError::TooLong {
            len: encoded.len(),
            max: max_encoded_len,
        });
    }
    Ok(encoded)
}

/// Decodes a Base64URL JSON cursor while enforcing `1..=max_encoded_len` BEFORE decoding.
pub fn decode_bounded_json_cursor<T: DeserializeOwned>(
    raw: &str,
    max_encoded_len: usize,
) -> Result<T, CursorError> {
    if raw.is_empty() {
        return Err(CursorError::Empty);
    }
    if raw.len() > max_encoded_len {
        return Err(CursorError::TooLong {
            len: raw.len(),
            max: max_encoded_len,
        });
    }
    let bytes = base64url_decode(raw).ok_or(CursorError::InvalidBase64)?;
    serde_json::from_slice(&bytes).map_err(|_| CursorError::InvalidJson)
}

/// Decodes an optional Base64URL JSON cursor with an upper byte bound.
pub fn decode_optional_bounded_json_cursor<T: DeserializeOwned>(
    raw: Option<&str>,
    max_encoded_len: usize,
) -> Result<Option<T>, CursorError> {
    match raw {
        None => Ok(None),
        Some(encoded) => decode_bounded_json_cursor(encoded, max_encoded_len).map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleCursor {
        ts: i64,
        id: String,
    }

    #[test]
    fn page_limit_enforces_non_zero_bounds_and_prevents_overflow() {
        assert_eq!(PageLimit::default().get(), DEFAULT_PAGE_LIMIT);
        assert_eq!(
            PageLimit::try_new(0),
            Err(PageLimitError::OutOfRange {
                max: DEFAULT_MAX_PAGE_LIMIT,
                actual: 0
            })
        );
        assert_eq!(
            PageLimit::try_new(DEFAULT_MAX_PAGE_LIMIT + 1),
            Err(PageLimitError::OutOfRange {
                max: DEFAULT_MAX_PAGE_LIMIT,
                actual: DEFAULT_MAX_PAGE_LIMIT + 1
            })
        );
        assert_eq!(
            PageLimit::try_new_with_max(1, 0),
            Err(PageLimitError::InvalidMax {
                max: 0,
                ceiling: MAX_PAGE_LIMIT_CEILING
            })
        );
        assert_eq!(
            PageLimit::try_new_with_max(1, usize::MAX),
            Err(PageLimitError::InvalidMax {
                max: usize::MAX,
                ceiling: MAX_PAGE_LIMIT_CEILING
            })
        );

        let max_limit = PageLimit::try_new_with_max(MAX_PAGE_LIMIT_CEILING, MAX_PAGE_LIMIT_CEILING)
            .expect("ceiling is valid");
        assert_eq!(max_limit.fetch_limit(), MAX_PAGE_LIMIT_CEILING + 1);
        assert_eq!(
            max_limit.fetch_limit_i64(),
            (MAX_PAGE_LIMIT_CEILING as i64) + 1
        );

        let limit = PageLimit::resolve(None, 25, 100).unwrap();
        assert_eq!(limit.get(), 25);
        assert_eq!(limit.fetch_limit(), 26);

        // Deserialize rejects 0 and > 200.
        assert!(serde_json::from_str::<PageLimit>("0").is_err());
        assert!(serde_json::from_str::<PageLimit>("201").is_err());
        assert_eq!(serde_json::from_str::<PageLimit>("10").unwrap().get(), 10);
    }

    #[test]
    fn paginate_and_grid_page_handle_boundaries_without_overflow() {
        let limit = PageLimit::try_new(2).unwrap();
        assert_eq!(
            limit.paginate(Vec::<u32>::new(), |x| *x),
            CursorPage::<u32, u32>::empty()
        );
        assert_eq!(
            limit.paginate(vec![10, 20], |x| *x),
            CursorPage::new(vec![10, 20], None)
        );
        assert_eq!(
            limit.paginate(vec![10, 20, 30], |x| *x),
            CursorPage::new(vec![10, 20], Some(20))
        );

        let gp = NumberedPage::new(vec![1, 2], 0, 0, 5);
        assert_eq!((gp.page, gp.page_size, gp.total_pages), (1, 1, 5));

        let gp_empty = NumberedPage::<u8>::new(vec![], 1, 50, 0);
        assert_eq!(gp_empty.total_pages, 0);

        let gp_max = NumberedPage::<u8>::new(vec![], 1, 1, u64::MAX);
        assert_eq!(gp_max.total_pages, u64::MAX);
        let gp_max2 = NumberedPage::<u8>::new(vec![], 1, u64::MAX, u64::MAX);
        assert_eq!(gp_max2.total_pages, 1);

        assert_eq!(NumberedPage::<u8>::checked_offset(0, 10), None);
        assert_eq!(NumberedPage::<u8>::checked_offset(1, 0), None);
        assert_eq!(NumberedPage::<u8>::checked_offset(3, 25), Some(50));
        assert_eq!(NumberedPage::<u8>::checked_offset(u64::MAX, 2), None);
        assert_eq!(NumberedPage::<u8>::checked_offset_i64(3, 25), Some(50));
        assert_eq!(NumberedPage::<u8>::checked_offset_i64(u64::MAX, 1), None);

        // try_paginate propagates bounded cursor encoding errors cleanly.
        let ok_page = limit
            .try_paginate(vec![10, 20, 30], |last| {
                encode_bounded_json_cursor(last, DEFAULT_MAX_CURSOR_BYTES)
            })
            .unwrap();
        assert_eq!(ok_page.items, vec![10, 20]);
        assert_eq!(
            decode_bounded_json_cursor::<u32>(ok_page.next_cursor.as_deref().unwrap(), 64).unwrap(),
            20
        );
        assert!(matches!(
            limit.try_paginate(vec![10, 20, 30], |last| encode_bounded_json_cursor(last, 1)),
            Err(CursorError::TooLong { .. })
        ));
    }

    #[test]
    fn bounded_json_cursor_roundtrips_and_rejects_malformed_or_oversized() {
        let cursor = SampleCursor {
            ts: 1_700_000_000_000,
            id: "item-42".into(),
        };
        let encoded = encode_json_cursor(&cursor).unwrap();
        let decoded: SampleCursor =
            decode_bounded_json_cursor(&encoded, DEFAULT_MAX_CURSOR_BYTES).unwrap();
        assert_eq!(decoded, cursor);

        assert_eq!(
            decode_optional_bounded_json_cursor::<SampleCursor>(None, DEFAULT_MAX_CURSOR_BYTES),
            Ok(None)
        );
        assert_eq!(
            decode_bounded_json_cursor::<SampleCursor>("", 64),
            Err(CursorError::Empty)
        );
        assert_eq!(
            decode_bounded_json_cursor::<SampleCursor>(&encoded, encoded.len() - 1),
            Err(CursorError::TooLong {
                len: encoded.len(),
                max: encoded.len() - 1,
            })
        );
        assert_eq!(
            encode_bounded_json_cursor(&cursor, encoded.len() - 1),
            Err(CursorError::TooLong {
                len: encoded.len(),
                max: encoded.len() - 1,
            })
        );
        assert_eq!(
            decode_bounded_json_cursor::<SampleCursor>("Zg==", 64),
            Err(CursorError::InvalidBase64)
        );
        assert_eq!(
            decode_bounded_json_cursor::<SampleCursor>(&base64url_encode(b"{bad-json"), 64),
            Err(CursorError::InvalidJson)
        );
        // Oversized invalid base64 must fail with TooLong BEFORE decoding.
        assert_eq!(
            decode_bounded_json_cursor::<SampleCursor>(&"!".repeat(128), 64),
            Err(CursorError::TooLong { len: 128, max: 64 })
        );
        assert_eq!(
            ApplicationError::from(CursorError::Empty).kind(),
            crate::error::ErrorKind::BadRequest
        );
        assert_eq!(
            ApplicationError::from(CursorError::EncodeFailed).kind(),
            crate::error::ErrorKind::Internal
        );
        assert_eq!(
            ApplicationError::from(PageLimit::try_new(0).unwrap_err()).kind(),
            crate::error::ErrorKind::BadRequest
        );
    }
}

//! Pure, zero-I/O pagination options and listed-object metadata (`SK-AR-02`).

use svrkit_core::EpochMs;

use super::{ObjectKey, ObjectKeyError, ObjectPrefix};

/// Default page size requested by [`ListObjectsOptions`].
pub const DEFAULT_LIST_MAX_KEYS: u32 = 1_000;

/// Maximum page size allowed by S3 `ListObjectsV2` and [`ListObjectsOptions`].
pub const MAX_LIST_KEYS_PER_PAGE: u32 = 1_000;

/// Default maximum XML payload size accepted when parsing S3 `ListObjectsV2` responses (`4 MiB`).
pub const DEFAULT_MAX_LIST_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed continuation-token length (`2048` bytes).
pub const MAX_CONTINUATION_TOKEN_LEN: usize = 2_048;

/// Validation error returned when an object listing continuation cursor violates bounds or
/// contains control characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ListCursorError {
    /// Continuation token is empty or exceeds [`MAX_CONTINUATION_TOKEN_LEN`].
    #[error("continuation token must be 1..={MAX_CONTINUATION_TOKEN_LEN} bytes")]
    InvalidLength,
    /// Continuation token contains ASCII control characters.
    #[error("continuation token must not contain control characters")]
    ControlCharacter,
}

/// Pure pagination parameters supplied to object prefix listing operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsOptions {
    prefix: ObjectPrefix,
    continuation_token: Option<String>,
    max_keys: u32,
}

impl Default for ListObjectsOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ListObjectsOptions {
    /// Creates default listing options targeting the root/bucket with `max_keys = 1000`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prefix: ObjectPrefix::root(),
            continuation_token: None,
            max_keys: DEFAULT_LIST_MAX_KEYS,
        }
    }

    /// Restricts listing to keys starting with `prefix`.
    #[must_use]
    pub fn with_prefix(mut self, prefix: ObjectPrefix) -> Self {
        self.prefix = prefix;
        self
    }

    /// Parses and sets a validated [`ObjectPrefix`].
    pub fn try_with_prefix(mut self, prefix: &str) -> Result<Self, ObjectKeyError> {
        self.prefix = ObjectPrefix::parse(prefix)?;
        Ok(self)
    }

    /// Resumes listing from an opaque continuation token returned by a previous [`ListObjectsPage`].
    #[must_use]
    pub fn with_continuation_token(mut self, token: impl Into<String>) -> Self {
        self.continuation_token = Some(token.into());
        self
    }

    /// Sets the maximum number of objects to return per page (clamped to `1..=1000`).
    #[must_use]
    pub fn with_max_keys(mut self, max_keys: u32) -> Self {
        self.max_keys = max_keys.clamp(1, MAX_LIST_KEYS_PER_PAGE);
        self
    }

    /// Returns the configured [`ObjectPrefix`].
    #[must_use]
    pub const fn prefix(&self) -> &ObjectPrefix {
        &self.prefix
    }

    /// Returns the opaque continuation cursor, if set.
    #[must_use]
    pub fn continuation_token(&self) -> Option<&str> {
        self.continuation_token.as_deref()
    }

    /// Returns the requested page size.
    #[must_use]
    pub const fn max_keys(&self) -> u32 {
        self.max_keys
    }

    /// Returns `max_keys` clamped to `1..=1000`.
    #[must_use]
    pub fn clamped_max_keys(&self) -> u32 {
        self.max_keys.clamp(1, MAX_LIST_KEYS_PER_PAGE)
    }

    /// Validates that any supplied continuation token is non-empty, bounded, and free of control
    /// characters.
    pub fn validate_cursor(&self) -> Result<(), ListCursorError> {
        if let Some(token) = &self.continuation_token {
            if token.is_empty() || token.len() > MAX_CONTINUATION_TOKEN_LEN {
                return Err(ListCursorError::InvalidLength);
            }
            if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ListCursorError::ControlCharacter);
            }
        }
        Ok(())
    }
}

/// Summary metadata for a single object returned by prefix listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedObject {
    pub key: ObjectKey,
    pub size: u64,
    pub last_modified: Option<EpochMs>,
    pub etag: Option<String>,
}

/// Single page of objects returned by prefix listing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListObjectsPage {
    pub objects: Vec<ListedObject>,
    pub next_continuation_token: Option<String>,
    pub is_truncated: bool,
    /// Count of external keys encountered on this page that did not satisfy strict [`ObjectKey`]
    /// validation and were skipped rather than failing the entire page.
    pub skipped_invalid_keys: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_prefix_validates_root_directory_and_rejects_traversal() {
        assert_eq!(ObjectPrefix::parse("").unwrap().as_str(), "");
        assert_eq!(ObjectPrefix::parse("blobs/").unwrap().as_str(), "blobs/");
        assert_eq!(
            ObjectPrefix::parse("blobs/ab/cd").unwrap().as_str(),
            "blobs/ab/cd"
        );
        assert!(ObjectPrefix::parse("/leading").is_err());
        assert!(ObjectPrefix::parse("/").is_err());
        assert!(ObjectPrefix::parse("a/../b").is_err());
        assert!(ObjectPrefix::parse("a//b").is_err());
        assert!(ObjectPrefix::parse(".hidden/").is_err());

        let opts = ListObjectsOptions::new()
            .try_with_prefix("blobs/")
            .unwrap()
            .with_continuation_token("tok-1")
            .with_max_keys(50);
        assert_eq!(opts.prefix().as_str(), "blobs/");
        assert_eq!(opts.continuation_token(), Some("tok-1"));
        assert_eq!(opts.max_keys(), 50);
    }
}

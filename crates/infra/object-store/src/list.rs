//! Pure, zero-I/O pagination options, listed-object metadata, and S3 `ListObjectsV2` /
//! error XML parsers (`SK-AR-02`).

use std::str::FromStr;

use jiff::Timestamp;
use svrkit_core::EpochMs;

use super::{ObjectKey, ObjectPrefix, PresignError};

/// Default page size requested by [`ListObjectsOptions`].
pub const DEFAULT_LIST_MAX_KEYS: u32 = 1_000;

/// Maximum page size allowed by S3 `ListObjectsV2` and [`ListObjectsOptions`].
pub const MAX_LIST_KEYS_PER_PAGE: u32 = 1_000;

/// Default maximum XML payload size accepted when parsing S3 `ListObjectsV2` responses (`4 MiB`).
pub const DEFAULT_MAX_LIST_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed continuation-token length (`2048` bytes).
pub const MAX_CONTINUATION_TOKEN_LEN: usize = 2_048;

const MAX_S3_ERROR_CODE_LEN: usize = 64;

/// Pure pagination parameters supplied to object prefix listing operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListObjectsOptions {
    pub prefix: ObjectPrefix,
    pub continuation_token: Option<String>,
    pub max_keys: u32,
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
    pub fn try_with_prefix(mut self, prefix: &str) -> Result<Self, PresignError> {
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

    /// Returns `max_keys` clamped to `1..=1000`.
    #[must_use]
    pub fn clamped_max_keys(&self) -> u32 {
        self.max_keys.clamp(1, MAX_LIST_KEYS_PER_PAGE)
    }

    /// Validates that any supplied continuation token is non-empty, bounded, and free of control
    /// characters.
    pub fn validate_cursor(&self) -> Result<(), &'static str> {
        if let Some(token) = &self.continuation_token {
            if token.is_empty() || token.len() > MAX_CONTINUATION_TOKEN_LEN {
                return Err("continuation token must be 1..=2048 bytes");
            }
            if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("continuation token must not contain control characters");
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
}

/// Pure parsing errors produced when decoding S3 `ListObjectsV2` XML payloads.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3ListXmlError {
    #[error("missing <ListBucketResult> element in S3 ListObjectsV2 XML")]
    MissingRoot,
    #[error("malformed XML element `{0}` in S3 ListObjectsV2 response")]
    MalformedElement(&'static str),
    #[error("invalid <IsTruncated> boolean value in S3 ListObjectsV2 response")]
    InvalidIsTruncated,
    #[error("invalid <Size> integer value in S3 ListObjectsV2 response")]
    InvalidSize,
    #[error("invalid <LastModified> timestamp in S3 ListObjectsV2 response")]
    InvalidLastModified,
    #[error("invalid object key in S3 ListObjectsV2 response")]
    InvalidKey,
    #[error("truncated S3 ListObjectsV2 response missing <NextContinuationToken>")]
    MissingContinuationToken,
}

/// Extracts only a safe S3 XML `<Code>...</Code>` token (`<= 64` `[A-Za-z0-9_-]` chars) so
/// arbitrary upstream error HTML/URLs/headers can never leak through error messages.
#[must_use]
pub fn extract_s3_xml_error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let start = text.find("<Code>")? + "<Code>".len();
    let rest = &text[start..];
    let end = rest.find("</Code>")?;
    let code = rest[..end].trim();
    if code.is_empty()
        || code.len() > MAX_S3_ERROR_CODE_LEN
        || !code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    Some(code.to_owned())
}

/// Pure parser for S3 `ListObjectsV2` (`GET /{bucket}?list-type=2`) XML responses.
///
/// Zero-byte directory placeholder keys ending in `/` are skipped automatically; all remaining
/// object keys are validated via [`ObjectKey::parse`], and `<LastModified>` timestamps are parsed
/// deterministically into UTC [`EpochMs`] without consulting system clocks or tzdb.
pub fn parse_s3_list_objects_v2_xml(xml: &str) -> Result<ListObjectsPage, S3ListXmlError> {
    let root_inner = extract_root_list_bucket_result(xml)?;

    let is_truncated = match extract_tag_text(root_inner, "IsTruncated")? {
        Some(raw) => match raw.trim() {
            "true" => true,
            "false" => false,
            _ => return Err(S3ListXmlError::InvalidIsTruncated),
        },
        None => false,
    };

    let next_continuation_token = extract_tag_text(root_inner, "NextContinuationToken")?
        .map(unescape_xml_entities)
        .transpose()?
        .filter(|s| !s.is_empty());

    if is_truncated && next_continuation_token.is_none() {
        return Err(S3ListXmlError::MissingContinuationToken);
    }

    let mut objects = Vec::new();
    let mut cursor = root_inner;
    while let Some((block, rest)) = next_tag_block(cursor, "Contents")? {
        cursor = rest;

        let raw_key =
            extract_tag_text(block, "Key")?.ok_or(S3ListXmlError::MalformedElement("Key"))?;
        let unescaped_key = unescape_xml_entities(raw_key)?;

        let size_raw =
            extract_tag_text(block, "Size")?.ok_or(S3ListXmlError::MalformedElement("Size"))?;
        let size = size_raw
            .trim()
            .parse::<u64>()
            .map_err(|_| S3ListXmlError::InvalidSize)?;

        // Standard S3 console directory markers end with `/` and have 0 bytes; skip them cleanly.
        if unescaped_key.ends_with('/') && size == 0 {
            continue;
        }

        let key = ObjectKey::parse(&unescaped_key).map_err(|_| S3ListXmlError::InvalidKey)?;

        let last_modified = match extract_tag_text(block, "LastModified")? {
            Some(raw_ts) => {
                let trimmed = raw_ts.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    let ts = Timestamp::from_str(trimmed)
                        .map_err(|_| S3ListXmlError::InvalidLastModified)?;
                    Some(EpochMs::from_millis(ts.as_millisecond()))
                }
            }
            None => None,
        };

        let etag = extract_tag_text(block, "ETag")?
            .map(unescape_xml_entities)
            .transpose()?
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        objects.push(ListedObject {
            key,
            size,
            last_modified,
            etag,
        });
    }

    Ok(ListObjectsPage {
        objects,
        next_continuation_token: if is_truncated {
            next_continuation_token
        } else {
            None
        },
        is_truncated,
    })
}

fn extract_root_list_bucket_result(xml: &str) -> Result<&str, S3ListXmlError> {
    let start_idx = xml
        .find("<ListBucketResult")
        .ok_or(S3ListXmlError::MissingRoot)?;
    let after_open_name = &xml[start_idx + "<ListBucketResult".len()..];
    let Some(gt_pos) = after_open_name.find('>') else {
        return Err(S3ListXmlError::MissingRoot);
    };
    let open_prefix = &after_open_name[..gt_pos];
    if let Some(first) = open_prefix.as_bytes().first()
        && !matches!(first, b' ' | b'\t' | b'\r' | b'\n' | b'/')
    {
        return Err(S3ListXmlError::MissingRoot);
    }
    if open_prefix.trim_end().ends_with('/') {
        return Ok("");
    }
    let inner_start = &after_open_name[gt_pos + 1..];
    let close_idx = inner_start
        .rfind("</ListBucketResult>")
        .ok_or(S3ListXmlError::MissingRoot)?;
    Ok(&inner_start[..close_idx])
}

fn next_tag_block<'a>(
    input: &'a str,
    tag: &'static str,
) -> Result<Option<(&'a str, &'a str)>, S3ListXmlError> {
    let mut search = input;
    while let Some(pos) = search.find('<') {
        let after_lt = search.get(pos + 1..).unwrap_or("");
        let Some(after_name) = after_lt.strip_prefix(tag) else {
            search = after_lt;
            continue;
        };
        let Some(next_byte) = after_name.as_bytes().first() else {
            return Err(S3ListXmlError::MalformedElement(tag));
        };
        if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            search = after_name;
            continue;
        }
        let Some(gt) = after_name.find('>') else {
            return Err(S3ListXmlError::MalformedElement(tag));
        };
        let attrs = after_name.get(..gt).unwrap_or("");
        let rest_after_open = after_name.get(gt + 1..).unwrap_or("");
        if attrs.trim_end().ends_with('/') {
            return Ok(Some(("", rest_after_open)));
        }
        let Some((inner, remaining)) = split_close_tag(rest_after_open, tag) else {
            return Err(S3ListXmlError::MalformedElement(tag));
        };
        return Ok(Some((inner, remaining)));
    }
    Ok(None)
}

fn split_close_tag<'a>(input: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let mut offset = 0usize;
    while let Some(rel) = input.get(offset..)?.find("</") {
        let close_start = offset + rel;
        let after_slash = input.get(close_start + 2..)?;
        if let Some(after_name) = after_slash.strip_prefix(tag)
            && let Some(remaining) = after_name.strip_prefix('>')
        {
            return Some((input.get(..close_start)?, remaining));
        }
        offset = close_start + 2;
    }
    None
}

fn extract_tag_text<'a>(
    input: &'a str,
    tag: &'static str,
) -> Result<Option<&'a str>, S3ListXmlError> {
    Ok(next_tag_block(input, tag)?.map(|(inner, _)| inner))
}

fn unescape_xml_entities(raw: &str) -> Result<String, S3ListXmlError> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(S3ListXmlError::MalformedElement("entity"));
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let code = u32::from_str_radix(&entity[2..], 16)
                    .map_err(|_| S3ListXmlError::MalformedElement("entity"))?;
                let ch = char::from_u32(code).ok_or(S3ListXmlError::MalformedElement("entity"))?;
                out.push(ch);
            }
            _ if entity.starts_with('#') => {
                let code = entity[1..]
                    .parse::<u32>()
                    .map_err(|_| S3ListXmlError::MalformedElement("entity"))?;
                let ch = char::from_u32(code).ok_or(S3ListXmlError::MalformedElement("entity"))?;
                out.push(ch);
            }
            _ => return Err(S3ListXmlError::MalformedElement("entity")),
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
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
    }

    #[test]
    fn parse_s3_list_objects_v2_xml_handles_pagination_timestamps_entities_and_dir_markers() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-bucket</Name>
  <Prefix>blobs/</Prefix>
  <KeyCount>3</KeyCount>
  <MaxKeys>2</MaxKeys>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok&amp;next=2</NextContinuationToken>
  <Contents>
    <Key>blobs/</Key>
    <LastModified>2026-01-01T00:00:00.000Z</LastModified>
    <ETag>&quot;d41d8cd98f00b204e9800998ecf8427e&quot;</ETag>
    <Size>0</Size>
  </Contents>
  <Contents>
    <Key>blobs/aa/bb/file-1.bin</Key>
    <LastModified>2026-01-15T08:30:45.500Z</LastModified>
    <ETag>&quot;etag-1&quot;</ETag>
    <Size>1024</Size>
  </Contents>
  <Contents>
    <Key>blobs/aa/bb/file-2.bin</Key>
    <LastModified>2026-01-16T00:00:00Z</LastModified>
    <ETag>&quot;etag-2&quot;</ETag>
    <Size>2048</Size>
  </Contents>
</ListBucketResult>"#;

        let page = parse_s3_list_objects_v2_xml(xml).expect("valid xml");
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok&next=2"));
        assert_eq!(page.objects.len(), 2);
        assert_eq!(page.objects[0].key.as_str(), "blobs/aa/bb/file-1.bin");
        assert_eq!(page.objects[0].size, 1024);
        assert_eq!(page.objects[0].etag.as_deref(), Some("\"etag-1\""));
        assert_eq!(
            page.objects[0].last_modified,
            Some(EpochMs::from_millis(
                Timestamp::from_str("2026-01-15T08:30:45.500Z")
                    .unwrap()
                    .as_millisecond()
            ))
        );
        assert_eq!(page.objects[1].key.as_str(), "blobs/aa/bb/file-2.bin");
        assert_eq!(page.objects[1].size, 2048);

        // Truncated without NextContinuationToken fails closed
        let bad_truncated =
            r#"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"#;
        assert_eq!(
            parse_s3_list_objects_v2_xml(bad_truncated),
            Err(S3ListXmlError::MissingContinuationToken)
        );

        // Traversal key in XML fails closed
        let bad_key = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>../escape</Key><Size>10</Size></Contents></ListBucketResult>"#;
        assert_eq!(
            parse_s3_list_objects_v2_xml(bad_key),
            Err(S3ListXmlError::InvalidKey)
        );
    }
}

//! Pure, zero-I/O pagination options, listed-object metadata, and (`s3` feature)
//! `quick-xml`-backed S3 `ListObjectsV2` / error XML parsers (`SK-AR-02`).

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

#[cfg(feature = "s3")]
const MAX_S3_ERROR_CODE_LEN: usize = 64;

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

/// Pure parsing errors produced when decoding S3 `ListObjectsV2` XML payloads.
#[cfg(feature = "s3")]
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
    #[error("truncated S3 ListObjectsV2 response missing <NextContinuationToken>")]
    MissingContinuationToken,
}

/// Extracts only a safe S3 XML `<Code>...</Code>` token (`<= 64` `[A-Za-z0-9_-]` chars) using
/// `quick-xml` so arbitrary upstream error HTML/URLs/headers can never leak through error messages.
#[cfg(feature = "s3")]
#[must_use]
pub fn extract_s3_xml_error_code(body: &[u8]) -> Option<String> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    let text = std::str::from_utf8(body).ok()?;
    let mut reader = Reader::from_str(text);
    let mut in_code = false;
    let mut code_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if e.local_name().as_ref() == "Code" {
                    in_code = true;
                    code_buf.clear();
                }
            }
            Ok(Event::End(e)) => {
                if in_code && e.local_name().as_ref() == "Code" {
                    let trimmed = code_buf.trim();
                    if !trimmed.is_empty()
                        && trimmed.len() <= MAX_S3_ERROR_CODE_LEN
                        && trimmed
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                    {
                        return Some(trimmed.to_owned());
                    }
                    return None;
                }
            }
            Ok(Event::Text(e)) if in_code => {
                code_buf.push_str(&e.xml10_content());
            }
            Ok(Event::CData(e)) if in_code => {
                code_buf.push_str(&e.xml10_content());
            }
            Ok(Event::GeneralRef(e)) if in_code => {
                if !push_xml_entity(&mut code_buf, &e) {
                    return None;
                }
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
    }
}

#[cfg(feature = "s3")]
fn push_xml_entity(buf: &mut String, entity: &quick_xml::events::BytesRef<'_>) -> bool {
    if let Ok(Some(ch)) = entity.resolve_char_ref() {
        buf.push(ch);
        return true;
    }
    if let Some(resolved) = quick_xml::escape::resolve_xml_entity(entity) {
        buf.push_str(resolved);
        return true;
    }
    false
}

/// Pure `quick-xml` parser for S3 `ListObjectsV2` (`GET /{bucket}?list-type=2`) XML responses.
///
/// - Zero-byte directory placeholder keys ending in `/` are skipped automatically.
/// - External keys that do not match strict [`ObjectKey`] rules are skipped gracefully (and
///   counted in [`ListObjectsPage::skipped_invalid_keys`]) instead of failing the entire page.
/// - `<LastModified>` timestamps are parsed deterministically into UTC [`EpochMs`] without
///   consulting system clocks or tzdb.
#[cfg(feature = "s3")]
pub fn parse_s3_list_objects_v2_xml(xml: &str) -> Result<ListObjectsPage, S3ListXmlError> {
    use quick_xml::Reader;
    use quick_xml::events::Event;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Field {
        IsTruncated,
        NextContinuationToken,
        ContentKey,
        ContentSize,
        ContentLastModified,
        ContentETag,
    }

    #[derive(Default)]
    struct RawContent {
        key: Option<String>,
        size: Option<String>,
        last_modified: Option<String>,
        etag: Option<String>,
    }

    let mut reader = Reader::from_str(xml);
    let mut found_root = false;
    let mut depth: usize = 0;
    let mut in_contents = false;
    let mut active_field: Option<Field> = None;
    let mut text_buf = String::new();

    let mut is_truncated: Option<bool> = None;
    let mut next_continuation_token: Option<String> = None;
    let mut current = RawContent::default();
    let mut objects = Vec::new();
    let mut skipped_invalid_keys = 0_usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if depth == 0 {
                    if name != "ListBucketResult" {
                        return Err(S3ListXmlError::MissingRoot);
                    }
                    found_root = true;
                } else if depth == 1 {
                    match name {
                        "IsTruncated" => {
                            active_field = Some(Field::IsTruncated);
                            text_buf.clear();
                        }
                        "NextContinuationToken" => {
                            active_field = Some(Field::NextContinuationToken);
                            text_buf.clear();
                        }
                        "Contents" => {
                            in_contents = true;
                            current = RawContent::default();
                        }
                        _ => {}
                    }
                } else if depth == 2 && in_contents {
                    active_field = match name {
                        "Key" => {
                            text_buf.clear();
                            Some(Field::ContentKey)
                        }
                        "Size" => {
                            text_buf.clear();
                            Some(Field::ContentSize)
                        }
                        "LastModified" => {
                            text_buf.clear();
                            Some(Field::ContentLastModified)
                        }
                        "ETag" => {
                            text_buf.clear();
                            Some(Field::ContentETag)
                        }
                        _ => None,
                    };
                }
                depth = depth.saturating_add(1);
            }
            Ok(Event::Empty(e)) => {
                let local = e.local_name();
                let name = local.as_ref();
                if depth == 0 {
                    if name == "ListBucketResult" {
                        found_root = true;
                    } else {
                        return Err(S3ListXmlError::MissingRoot);
                    }
                } else if depth == 2 && in_contents {
                    match name {
                        "Key" => current.key = Some(String::new()),
                        "Size" => current.size = Some(String::new()),
                        "LastModified" => current.last_modified = Some(String::new()),
                        "ETag" => current.etag = Some(String::new()),
                        _ => {}
                    }
                }
            }
            Ok(Event::Text(e)) => {
                if active_field.is_some() {
                    text_buf.push_str(&e.xml10_content());
                }
            }
            Ok(Event::CData(e)) => {
                if active_field.is_some() {
                    text_buf.push_str(&e.xml10_content());
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if active_field.is_some() && !push_xml_entity(&mut text_buf, &e) {
                    return Err(S3ListXmlError::MalformedElement("entity"));
                }
            }
            Ok(Event::End(e)) => {
                if depth == 0 {
                    return Err(S3ListXmlError::MalformedElement("ListBucketResult"));
                }
                depth -= 1;
                let local = e.local_name();
                let name = local.as_ref();
                if depth == 1 {
                    if in_contents && name == "Contents" {
                        in_contents = false;
                        let entry = std::mem::take(&mut current);
                        finalize_content_entry(
                            entry.key,
                            entry.size,
                            entry.last_modified,
                            entry.etag,
                            &mut objects,
                            &mut skipped_invalid_keys,
                        )?;
                    } else if let Some(field) = active_field.take() {
                        match field {
                            Field::IsTruncated => {
                                is_truncated = Some(match text_buf.trim() {
                                    "true" => true,
                                    "false" => false,
                                    _ => return Err(S3ListXmlError::InvalidIsTruncated),
                                });
                            }
                            Field::NextContinuationToken if !text_buf.is_empty() => {
                                next_continuation_token = Some(std::mem::take(&mut text_buf));
                            }
                            _ => {}
                        }
                    }
                } else if depth == 2
                    && in_contents
                    && let Some(field) = active_field.take()
                {
                    let val = std::mem::take(&mut text_buf);
                    match field {
                        Field::ContentKey => current.key = Some(val),
                        Field::ContentSize => current.size = Some(val),
                        Field::ContentLastModified => current.last_modified = Some(val),
                        Field::ContentETag => current.etag = Some(val),
                        _ => {}
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => return Err(S3ListXmlError::MalformedElement("xml")),
            _ => {}
        }
    }

    if !found_root || depth != 0 {
        return Err(S3ListXmlError::MissingRoot);
    }

    let truncated = is_truncated.unwrap_or(false);
    if truncated && next_continuation_token.is_none() {
        return Err(S3ListXmlError::MissingContinuationToken);
    }

    Ok(ListObjectsPage {
        objects,
        next_continuation_token: if truncated {
            next_continuation_token
        } else {
            None
        },
        is_truncated: truncated,
        skipped_invalid_keys,
    })
}

#[cfg(feature = "s3")]
fn finalize_content_entry(
    raw_key_opt: Option<String>,
    size_opt: Option<String>,
    last_modified_opt: Option<String>,
    etag_opt: Option<String>,
    objects: &mut Vec<ListedObject>,
    skipped_invalid_keys: &mut usize,
) -> Result<(), S3ListXmlError> {
    let raw_key = raw_key_opt.ok_or(S3ListXmlError::MalformedElement("Key"))?;
    let size_raw = size_opt.ok_or(S3ListXmlError::MalformedElement("Size"))?;
    let size = size_raw
        .trim()
        .parse::<u64>()
        .map_err(|_| S3ListXmlError::InvalidSize)?;

    // Standard S3 console directory markers end with `/` and have 0 bytes; skip silently.
    if raw_key.ends_with('/') && size == 0 {
        return Ok(());
    }

    // Gracefully skip external keys that do not conform to strict ObjectKey rules rather than
    // crashing the entire listing page.
    let Ok(key) = ObjectKey::parse(&raw_key) else {
        *skipped_invalid_keys = skipped_invalid_keys.saturating_add(1);
        return Ok(());
    };

    let last_modified = match last_modified_opt {
        Some(raw_ts) => {
            let trimmed = raw_ts.trim();
            if trimmed.is_empty() {
                None
            } else {
                let ms = parse_rfc3339_ms(trimmed).ok_or(S3ListXmlError::InvalidLastModified)?;
                Some(EpochMs::from_millis(ms))
            }
        }
        None => None,
    };

    let etag = etag_opt
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    objects.push(ListedObject {
        key,
        size,
        last_modified,
        etag,
    });
    Ok(())
}

/// Pure RFC 3339 timestamp parser (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`) returning
/// milliseconds since the UNIX epoch.
#[cfg(feature = "s3")]
fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: u32 = s.get(5..7)?.parse().ok()?;
    let day: u32 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let minute: i64 = s.get(14..16)?.parse().ok()?;
    let second: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }

    let mut rest = s.get(19..)?;
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let frac = after_dot.get(..frac_len)?;
        let mut scale = 100_i64;
        for b in frac.bytes().take(3) {
            millis += i64::from(b - b'0') * scale;
            scale /= 10;
        }
        rest = after_dot.get(frac_len..)?;
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && rest.as_bytes().get(3) == Some(&b':') {
        let sign: i64 = match rest.as_bytes().first()? {
            b'+' => 1,
            b'-' => -1,
            _ => return None,
        };
        let off_h: i64 = rest.get(1..3)?.parse().ok()?;
        let off_m: i64 = rest.get(4..6)?.parse().ok()?;
        if !(0..=23).contains(&off_h) || !(0..=59).contains(&off_m) {
            return None;
        }
        sign * (off_h * 3600 + off_m * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)?
        .checked_sub(offset_secs)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

#[cfg(feature = "s3")]
const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[cfg(feature = "s3")]
const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
#[cfg(feature = "s3")]
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let d = day as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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

    #[cfg(feature = "s3")]
    #[test]
    fn parse_s3_list_objects_v2_xml_handles_pagination_entities_dir_markers_and_skips_external_keys()
     {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>demo-bucket</Name>
  <Prefix>blobs/</Prefix>
  <KeyCount>5</KeyCount>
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
    <Key>blobs/external upload/my file (1).pdf</Key>
    <LastModified>2026-01-14T00:00:00Z</LastModified>
    <Size>42</Size>
  </Contents>
  <Contents>
    <Key>../escape</Key>
    <Size>10</Size>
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
        assert_eq!(page.skipped_invalid_keys, 2);
        assert_eq!(page.objects.len(), 2);
        let first = page.objects.first().expect("first object");
        let second = page.objects.get(1).expect("second object");
        assert_eq!(first.key.as_str(), "blobs/aa/bb/file-1.bin");
        assert_eq!(first.size, 1024);
        assert_eq!(first.etag.as_deref(), Some("\"etag-1\""));
        assert_eq!(
            first.last_modified,
            Some(EpochMs::from_millis(1_768_465_845_500))
        );
        assert_eq!(second.key.as_str(), "blobs/aa/bb/file-2.bin");
        assert_eq!(second.size, 2048);

        // Truncated without NextContinuationToken fails closed
        let bad_truncated =
            r#"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>"#;
        assert_eq!(
            parse_s3_list_objects_v2_xml(bad_truncated),
            Err(S3ListXmlError::MissingContinuationToken)
        );

        // Error XML extraction via quick-xml
        let err_xml =
            b"<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code><Message>secret</Message></Error>";
        assert_eq!(
            extract_s3_xml_error_code(err_xml).as_deref(),
            Some("AccessDenied")
        );
        assert_eq!(
            extract_s3_xml_error_code(b"<Error><Code>bad code with space</Code></Error>"),
            None
        );
    }
}

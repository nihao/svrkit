//! Pure RFC 9110 §8.8.3 / §13.1 entity-tag parsing, formatting, and conditional request evaluation.

use core::fmt;

use thiserror::Error;

/// Error returned when parsing an RFC 9110 `entity-tag` or conditional header list fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EtagError {
    #[error("entity-tag or precondition header is malformed")]
    Malformed,
}

/// Error returned when parsing an `If-Match` optimistic-concurrency version header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IfMatchVersionError {
    #[error("If-Match header is required")]
    Missing,
    #[error("If-Match header is malformed or does not contain a strong version ETag")]
    Malformed,
    #[error("If-Match version 0 is not permitted for this operation")]
    ZeroNotAllowed,
}

/// Policy controlling whether version `0` (`"v0"`) is accepted by [`parse_if_match_version`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InitialVersion {
    /// Rejects `"v0"` (versions must be `>= 1`).
    RejectZero,
    /// Accepts `"v0"` (e.g. initial creation / unversioned resource baseline).
    AllowZero,
}

/// High-level precondition evaluation error for `If-Match` enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PreconditionError {
    #[error("If-Match header is required")]
    MissingIfMatch,
    #[error("If-Match header is malformed")]
    MalformedIfMatch,
    #[error("precondition failed")]
    PreconditionFailed,
}

/// Parsed RFC 9110 §8.8.3 `entity-tag` (`"opaque"` or `W/"opaque"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityTag {
    weak: bool,
    opaque: String,
}

impl EntityTag {
    /// Constructs a strong entity-tag (`"<opaque>"`), validating RFC 9110 `etagc` bytes.
    pub fn strong(opaque: impl Into<String>) -> Result<Self, EtagError> {
        let opaque = opaque.into();
        if !is_valid_opaque_tag(&opaque) {
            return Err(EtagError::Malformed);
        }
        Ok(Self {
            weak: false,
            opaque,
        })
    }

    /// Constructs a weak entity-tag (`W/"<opaque>"`), validating RFC 9110 `etagc` bytes.
    pub fn weak(opaque: impl Into<String>) -> Result<Self, EtagError> {
        let opaque = opaque.into();
        if !is_valid_opaque_tag(&opaque) {
            return Err(EtagError::Malformed);
        }
        Ok(Self { weak: true, opaque })
    }

    /// Parses a single RFC 9110 `entity-tag` (`"opaque"` or `W/"opaque"`).
    ///
    /// Per RFC 9110 §8.8.3, the weak indicator `W/` is strictly case-sensitive.
    pub fn parse(raw: &str) -> Result<Self, EtagError> {
        let trimmed = trim_http_ows(raw);
        let (weak, rest) = if let Some(after_weak) = trimmed.strip_prefix("W/") {
            (true, after_weak)
        } else {
            (false, trimmed)
        };

        let quoted = rest
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .ok_or(EtagError::Malformed)?;

        if !is_valid_opaque_tag(quoted) {
            return Err(EtagError::Malformed);
        }

        Ok(Self {
            weak,
            opaque: quoted.to_owned(),
        })
    }

    /// Returns `true` when this entity-tag carries the `W/` weak indicator.
    #[must_use]
    pub const fn is_weak(&self) -> bool {
        self.weak
    }

    /// Returns the unquoted `opaque-tag` content.
    #[must_use]
    pub fn opaque(&self) -> &str {
        &self.opaque
    }

    /// RFC 9110 §8.8.3.2 strong comparison: neither tag is weak and their opaque-tags match
    /// character-by-character.
    #[must_use]
    pub fn strong_eq(&self, other: &Self) -> bool {
        !self.weak && !other.weak && self.opaque == other.opaque
    }

    /// RFC 9110 §8.8.3.2 weak comparison: opaque-tags match regardless of weak indicators.
    #[must_use]
    pub fn weak_eq(&self, other: &Self) -> bool {
        self.opaque == other.opaque
    }
}

impl fmt::Display for EntityTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.weak {
            write!(f, "W/\"{}\"", self.opaque)
        } else {
            write!(f, "\"{}\"", self.opaque)
        }
    }
}

/// Parsed RFC 9110 `If-Match` / `If-None-Match` condition (`"*"` or `1#entity-tag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityTagCondition {
    /// Unquoted wildcard `*`.
    Any,
    /// One or more parsed entity-tags.
    Tags(Vec<EntityTag>),
}

/// HTTP method class controlling RFC 9110 §13.1.2 `If-None-Match` status branching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConditionalMethod {
    /// `GET` or `HEAD` -> matching `If-None-Match` yields `304 Not Modified`.
    GetOrHead,
    /// Any other method (`POST`, `PUT`, `PATCH`, `DELETE`, ...) -> matching yields `412`.
    Other,
}

impl ConditionalMethod {
    /// Classifies an HTTP method string according to RFC 9110 §13.1.2.
    #[must_use]
    pub fn from_method_str(method: &str) -> Self {
        if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
            Self::GetOrHead
        } else {
            Self::Other
        }
    }
}

/// Result of evaluating an `If-Match` header against an optional current representation ETag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IfMatchOutcome {
    /// No `If-Match` header was supplied.
    NoHeader,
    /// The `If-Match` precondition is satisfied.
    Matched,
    /// The `If-Match` precondition failed (`412 Precondition Failed`).
    Failed,
}

/// Result of evaluating an `If-None-Match` header against an optional current representation ETag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IfNoneMatchOutcome {
    /// Precondition passed; continue executing the request normally.
    Proceed,
    /// Matched on `GET` or `HEAD`; respond with `304 Not Modified` without reading body content.
    NotModified,
    /// Matched on a non-`GET`/`HEAD` method; respond with `412 Precondition Failed`.
    PreconditionFailed,
}

/// Formats a strong version entity-tag as `"v{version}"`.
#[must_use]
pub fn format_version_etag(version: u64) -> String {
    format!("\"v{version}\"")
}

/// Formats a strong SHA-256 content entity-tag as `"sha256:{hex}"` (lowercased, trimmed).
#[must_use]
pub fn format_sha256_etag(hex_digest: &str) -> String {
    let trimmed = hex_digest.trim();
    let normalized = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    format!("\"sha256:{}\"", normalized.to_ascii_lowercase())
}

/// Formats a weak entity-tag as `W/"{opaque}"`, validating RFC 9110 `etagc` bytes.
pub fn format_weak_etag(opaque: &str) -> Result<String, EtagError> {
    Ok(EntityTag::weak(opaque)?.to_string())
}

/// Maximum number of entity-tags accepted in a single conditional header evaluation.
pub const MAX_ETAG_LIST_ITEMS: usize = 64;

/// Maximum number of RFC 9110 §5.6.1.2 empty list elements tolerated across header values.
pub const MAX_ETAG_LIST_EMPTY_ITEMS: usize = 32;

/// Maximum total byte length scanned across conditional header values.
pub const MAX_ETAG_HEADER_BYTES: usize = 8192;

/// Parses one or more `If-Match` or `If-None-Match` header values into an [`EntityTagCondition`].
///
/// Properly tokenizes RFC 9110 §5.6.1 comma-separated lists where commas may appear inside quoted
/// opaque-tags (for example `"a,b", W/"c,d"`) and ignores a bounded number of empty list elements
/// (leading, trailing, consecutive, or across multiple header lines) while guarding against
/// pathological inputs.
///
/// - Empty iterator -> `Ok(None)`.
/// - Sole unquoted `*` (with optional surrounding HTTP OWS) -> `Ok(Some(EntityTagCondition::Any))`.
/// - Wildcard combined with any entity-tag, commas, or extra header values ->
///   `Err(EtagError::Malformed)`.
/// - Empty/comma-only headers, invalid entity-tags, unterminated quotes, or inputs exceeding
///   [`MAX_ETAG_LIST_ITEMS`] / [`MAX_ETAG_LIST_EMPTY_ITEMS`] / [`MAX_ETAG_HEADER_BYTES`] ->
///   `Err(EtagError::Malformed)`.
pub fn parse_entity_tag_condition<I, S>(
    header_values: I,
) -> Result<Option<EntityTagCondition>, EtagError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut header_count: usize = 0;
    let mut total_bytes: usize = 0;
    let mut empty_items: usize = 0;
    let mut saw_comma = false;
    let mut saw_wildcard = false;
    let mut tags = Vec::new();

    for raw_header in header_values {
        header_count = header_count.saturating_add(1);
        let raw = raw_header.as_ref();
        total_bytes = total_bytes.saturating_add(raw.len());
        if total_bytes > MAX_ETAG_HEADER_BYTES {
            return Err(EtagError::Malformed);
        }

        let (items, header_had_comma) = split_etag_list(raw, &mut empty_items)?;
        saw_comma |= header_had_comma;

        for item in items {
            if item == "*" {
                saw_wildcard = true;
            } else {
                if tags.len() >= MAX_ETAG_LIST_ITEMS {
                    return Err(EtagError::Malformed);
                }
                tags.push(EntityTag::parse(item)?);
            }
        }
    }

    if header_count == 0 {
        return Ok(None);
    }

    if saw_wildcard {
        if !tags.is_empty() || saw_comma || header_count > 1 {
            return Err(EtagError::Malformed);
        }
        return Ok(Some(EntityTagCondition::Any));
    }

    if tags.is_empty() {
        return Err(EtagError::Malformed);
    }

    Ok(Some(EntityTagCondition::Tags(tags)))
}

/// Parses a single strong version `If-Match` value (`"v{N}"`) according to `initial`.
///
/// Rejects weak tags (`W/"v1"`), wildcards (`*`), lists, non-numeric or leading-zero versions
/// (`"v01"`), and `"v0"` when `initial == InitialVersion::RejectZero`.
pub fn parse_if_match_version(
    raw: &str,
    initial: InitialVersion,
) -> Result<u64, IfMatchVersionError> {
    let tag = EntityTag::parse(raw).map_err(|_| IfMatchVersionError::Malformed)?;
    if tag.is_weak() {
        return Err(IfMatchVersionError::Malformed);
    }
    let digits = tag
        .opaque()
        .strip_prefix('v')
        .ok_or(IfMatchVersionError::Malformed)?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(IfMatchVersionError::Malformed);
    }
    let version = digits
        .parse::<u64>()
        .map_err(|_| IfMatchVersionError::Malformed)?;
    if version == 0 && initial == InitialVersion::RejectZero {
        return Err(IfMatchVersionError::ZeroNotAllowed);
    }
    Ok(version)
}

/// Parses a sequence of `If-Match` header values expecting exactly one strong version ETag.
pub fn parse_if_match_version_headers<I, S>(
    header_values: I,
    initial: InitialVersion,
) -> Result<u64, IfMatchVersionError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = header_values.into_iter();
    let Some(first) = iter.next() else {
        return Err(IfMatchVersionError::Missing);
    };
    if iter.next().is_some() {
        return Err(IfMatchVersionError::Malformed);
    }
    parse_if_match_version(first.as_ref(), initial)
}

/// Evaluates `If-Match` header values against `current_etag` using RFC 9110 §13.1.1 **strong
/// comparison**.
pub fn evaluate_if_match<I, S>(
    header_values: I,
    current_etag: Option<&str>,
) -> Result<IfMatchOutcome, EtagError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let Some(condition) = parse_entity_tag_condition(header_values)? else {
        return Ok(IfMatchOutcome::NoHeader);
    };

    let matched = match condition {
        EntityTagCondition::Any => current_etag.is_some(),
        EntityTagCondition::Tags(tags) => match current_etag {
            None => false,
            Some(raw_current) => {
                let current = EntityTag::parse(raw_current)?;
                tags.iter().any(|tag| tag.strong_eq(&current))
            }
        },
    };

    if matched {
        Ok(IfMatchOutcome::Matched)
    } else {
        Ok(IfMatchOutcome::Failed)
    }
}

/// Requires an `If-Match` header and evaluates it using RFC 9110 strong comparison.
///
/// - Missing `If-Match` -> [`PreconditionError::MissingIfMatch`] (`428`)
/// - Malformed header -> [`PreconditionError::MalformedIfMatch`] (`400`)
/// - Mismatch -> [`PreconditionError::PreconditionFailed`] (`412`)
pub fn require_if_match<I, S>(
    header_values: I,
    current_etag: Option<&str>,
) -> Result<(), PreconditionError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    match evaluate_if_match(header_values, current_etag) {
        Ok(IfMatchOutcome::Matched) => Ok(()),
        Ok(IfMatchOutcome::NoHeader) => Err(PreconditionError::MissingIfMatch),
        Ok(IfMatchOutcome::Failed) => Err(PreconditionError::PreconditionFailed),
        Err(EtagError::Malformed) => Err(PreconditionError::MalformedIfMatch),
    }
}

/// Evaluates `If-None-Match` header values against `current_etag` using RFC 9110 §13.1.2 **weak
/// comparison** and branches on `method` (`GET`/`HEAD` -> `304`, other methods -> `412`).
pub fn evaluate_if_none_match<I, S>(
    header_values: I,
    current_etag: Option<&str>,
    method: ConditionalMethod,
) -> Result<IfNoneMatchOutcome, EtagError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let Some(condition) = parse_entity_tag_condition(header_values)? else {
        return Ok(IfNoneMatchOutcome::Proceed);
    };

    let matched = match condition {
        EntityTagCondition::Any => current_etag.is_some(),
        EntityTagCondition::Tags(tags) => match current_etag {
            None => false,
            Some(raw_current) => {
                let current = EntityTag::parse(raw_current)?;
                tags.iter().any(|tag| tag.weak_eq(&current))
            }
        },
    };

    if !matched {
        return Ok(IfNoneMatchOutcome::Proceed);
    }

    match method {
        ConditionalMethod::GetOrHead => Ok(IfNoneMatchOutcome::NotModified),
        ConditionalMethod::Other => Ok(IfNoneMatchOutcome::PreconditionFailed),
    }
}

/// Convenience wrapper for [`evaluate_if_none_match`] on `GET`/`HEAD` requests.
pub fn evaluate_if_none_match_for_get<I, S>(
    header_values: I,
    current_etag: Option<&str>,
) -> Result<IfNoneMatchOutcome, EtagError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    evaluate_if_none_match(header_values, current_etag, ConditionalMethod::GetOrHead)
}

fn trim_http_ows(s: &str) -> &str {
    s.trim_matches(|c: char| matches!(c, ' ' | '\t'))
}

fn is_valid_opaque_tag(opaque: &str) -> bool {
    opaque
        .bytes()
        .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
}

/// Splits a comma-separated RFC 9110 §5.6.1 ETag list without splitting commas inside double
/// quotes, ignoring up to [`MAX_ETAG_LIST_EMPTY_ITEMS`] empty elements.
fn split_etag_list<'a>(
    raw: &'a str,
    empty_items: &mut usize,
) -> Result<(Vec<&'a str>, bool), EtagError> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    let mut saw_comma = false;

    for (idx, byte) in raw.bytes().enumerate() {
        match byte {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                saw_comma = true;
                let part = trim_http_ows(&raw[start..idx]);
                if part.is_empty() {
                    *empty_items = empty_items.saturating_add(1);
                    if *empty_items > MAX_ETAG_LIST_EMPTY_ITEMS {
                        return Err(EtagError::Malformed);
                    }
                } else {
                    if items.len() >= MAX_ETAG_LIST_ITEMS {
                        return Err(EtagError::Malformed);
                    }
                    items.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quotes {
        return Err(EtagError::Malformed);
    }

    let tail = trim_http_ows(&raw[start..]);
    if tail.is_empty() {
        *empty_items = empty_items.saturating_add(1);
        if *empty_items > MAX_ETAG_LIST_EMPTY_ITEMS {
            return Err(EtagError::Malformed);
        }
    } else {
        if items.len() >= MAX_ETAG_LIST_ITEMS {
            return Err(EtagError::Malformed);
        }
        items.push(tail);
    }
    Ok((items, saw_comma))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatting_and_parsing_strong_weak_and_commas_in_quotes() {
        assert_eq!(format_version_etag(0), "\"v0\"");
        assert_eq!(format_version_etag(42), "\"v42\"");
        assert_eq!(
            format_sha256_etag("  ABCDEF0123  "),
            "\"sha256:abcdef0123\""
        );
        assert_eq!(format_sha256_etag("sha256:AABB"), "\"sha256:aabb\"");
        assert_eq!(format_weak_etag("v1").unwrap(), "W/\"v1\"");

        let strong = EntityTag::parse("\"a,b\"").unwrap();
        assert!(!strong.is_weak());
        assert_eq!(strong.opaque(), "a,b");

        let weak = EntityTag::parse("W/\"a,b\"").unwrap();
        assert!(weak.is_weak());
        assert_eq!(weak.opaque(), "a,b");

        assert!(strong.weak_eq(&weak));
        assert!(!strong.strong_eq(&weak));
        assert!(strong.strong_eq(&EntityTag::strong("a,b").unwrap()));
        assert!(!weak.strong_eq(&weak));

        // Lowercase w/ is invalid per RFC 9110 §8.8.3.
        assert_eq!(EntityTag::parse("w/\"v1\""), Err(EtagError::Malformed));
        // Unquoted, control chars, spaces inside quotes are invalid.
        for bad in ["v1", "\"a b\"", "\"a\nb\"", "\"unterminated", "W/v1"] {
            assert_eq!(EntityTag::parse(bad), Err(EtagError::Malformed));
        }

        // List with commas inside quoted opaque tags.
        let cond = parse_entity_tag_condition(["\"a,b\", W/\"c,d\", \"e\""])
            .unwrap()
            .unwrap();
        assert_eq!(
            cond,
            EntityTagCondition::Tags(vec![
                EntityTag::strong("a,b").unwrap(),
                EntityTag::weak("c,d").unwrap(),
                EntityTag::strong("e").unwrap(),
            ])
        );

        // Quoted "*" is a tag, unquoted * is wildcard.
        assert_eq!(
            parse_entity_tag_condition(["*"]).unwrap(),
            Some(EntityTagCondition::Any)
        );
        assert_eq!(
            parse_entity_tag_condition(["\"*\""]).unwrap(),
            Some(EntityTagCondition::Tags(vec![
                EntityTag::strong("*").unwrap()
            ]))
        );
        assert_eq!(
            parse_entity_tag_condition(["*, \"v1\""]),
            Err(EtagError::Malformed)
        );
        assert_eq!(
            parse_entity_tag_condition(["*,"]),
            Err(EtagError::Malformed)
        );
        assert_eq!(
            parse_entity_tag_condition([", *"]),
            Err(EtagError::Malformed)
        );
        assert_eq!(
            parse_entity_tag_condition(["*", "*"]),
            Err(EtagError::Malformed)
        );
        assert_eq!(parse_entity_tag_condition([""]), Err(EtagError::Malformed));
        assert_eq!(
            parse_entity_tag_condition([", , "]),
            Err(EtagError::Malformed)
        );

        // RFC 9110 §5.6.1.2 empty elements (leading, trailing, consecutive, cross-line)
        // are ignored while preserving commas inside quoted tags.
        assert_eq!(
            parse_entity_tag_condition([", \"a,b\", , W/\"c,d\","]).unwrap(),
            Some(EntityTagCondition::Tags(vec![
                EntityTag::strong("a,b").unwrap(),
                EntityTag::weak("c,d").unwrap(),
            ]))
        );
        assert_eq!(
            parse_entity_tag_condition([", ", "\"v1\",", " , W/\"v2\" , "]).unwrap(),
            Some(EntityTagCondition::Tags(vec![
                EntityTag::strong("v1").unwrap(),
                EntityTag::weak("v2").unwrap(),
            ]))
        );

        // Pathological inputs are bounded and rejected.
        let too_many_commas = format!("{}\"v1\"", ",".repeat(MAX_ETAG_LIST_EMPTY_ITEMS + 2));
        assert_eq!(
            parse_entity_tag_condition([too_many_commas.as_str()]),
            Err(EtagError::Malformed)
        );
        let too_many_tags = (0..=MAX_ETAG_LIST_ITEMS)
            .map(|i| format!("\"v{i}\""))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(
            parse_entity_tag_condition([too_many_tags.as_str()]),
            Err(EtagError::Malformed)
        );
        let oversized = format!("\"{}\"", "a".repeat(MAX_ETAG_HEADER_BYTES));
        assert_eq!(
            parse_entity_tag_condition([oversized.as_str()]),
            Err(EtagError::Malformed)
        );
    }

    #[test]
    fn if_match_version_parsing_enforces_initial_version_policy() {
        assert_eq!(
            parse_if_match_version("\"v1\"", InitialVersion::RejectZero),
            Ok(1)
        );
        assert_eq!(
            parse_if_match_version(" \"v99\" ", InitialVersion::RejectZero),
            Ok(99)
        );
        assert_eq!(
            parse_if_match_version("\"v0\"", InitialVersion::RejectZero),
            Err(IfMatchVersionError::ZeroNotAllowed)
        );
        assert_eq!(
            parse_if_match_version("\"v0\"", InitialVersion::AllowZero),
            Ok(0)
        );

        for bad in [
            "W/\"v1\"", "*", "\"v01\"", "\"v\"", "\"v-1\"", "\"1\"", "v1",
        ] {
            assert_eq!(
                parse_if_match_version(bad, InitialVersion::AllowZero),
                Err(IfMatchVersionError::Malformed),
                "expected malformed for {bad}"
            );
        }

        assert_eq!(
            parse_if_match_version_headers::<[&str; 0], &str>([], InitialVersion::RejectZero),
            Err(IfMatchVersionError::Missing)
        );
        assert_eq!(
            parse_if_match_version_headers(["\"v1\"", "\"v2\""], InitialVersion::RejectZero),
            Err(IfMatchVersionError::Malformed)
        );
    }

    #[test]
    fn evaluate_if_match_and_if_none_match_rfc9110_matrix() {
        // If-Match: absent -> NoHeader; require_if_match -> MissingIfMatch (428)
        assert_eq!(
            evaluate_if_match::<[&str; 0], &str>([], Some("\"v1\"")),
            Ok(IfMatchOutcome::NoHeader)
        );
        assert_eq!(
            require_if_match::<[&str; 0], &str>([], Some("\"v1\"")),
            Err(PreconditionError::MissingIfMatch)
        );

        // Strong match succeeds; weak header or weak current fails (412)
        assert_eq!(
            require_if_match(["\"a,b\", \"v2\""], Some("\"a,b\"")),
            Ok(())
        );
        assert_eq!(
            require_if_match(["W/\"v2\""], Some("\"v2\"")),
            Err(PreconditionError::PreconditionFailed)
        );
        assert_eq!(
            require_if_match(["\"v2\""], Some("W/\"v2\"")),
            Err(PreconditionError::PreconditionFailed)
        );

        // Wildcard * succeeds when resource exists, fails when resource absent
        assert_eq!(require_if_match(["*"], Some("W/\"v1\"")), Ok(()));
        assert_eq!(
            require_if_match(["*"], None),
            Err(PreconditionError::PreconditionFailed)
        );

        // If-None-Match: weak comparison + method branching (GET/HEAD -> 304, write -> 412)
        assert_eq!(
            evaluate_if_none_match(
                ["W/\"a,b\", \"v9\""],
                Some("\"a,b\""),
                ConditionalMethod::GetOrHead
            ),
            Ok(IfNoneMatchOutcome::NotModified)
        );
        assert_eq!(
            evaluate_if_none_match(["\"v1\""], Some("W/\"v1\""), ConditionalMethod::GetOrHead),
            Ok(IfNoneMatchOutcome::NotModified)
        );
        assert_eq!(
            evaluate_if_none_match(["W/\"v1\""], Some("\"v1\""), ConditionalMethod::Other),
            Ok(IfNoneMatchOutcome::PreconditionFailed)
        );
        assert_eq!(
            evaluate_if_none_match(["*"], Some("\"v1\""), ConditionalMethod::Other),
            Ok(IfNoneMatchOutcome::PreconditionFailed)
        );
        assert_eq!(
            evaluate_if_none_match(["*"], None, ConditionalMethod::Other),
            Ok(IfNoneMatchOutcome::Proceed)
        );
        assert_eq!(
            evaluate_if_none_match(["\"v2\""], Some("\"v1\""), ConditionalMethod::GetOrHead),
            Ok(IfNoneMatchOutcome::Proceed)
        );
        assert_eq!(
            ConditionalMethod::from_method_str("HEAD"),
            ConditionalMethod::GetOrHead
        );
        assert_eq!(
            ConditionalMethod::from_method_str("PUT"),
            ConditionalMethod::Other
        );
    }
}

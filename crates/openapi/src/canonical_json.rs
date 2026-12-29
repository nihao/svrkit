//! Pure deterministic canonical JSON serialization, SHA-256 hashing, snapshot drift evaluation,
//! and RFC 6901 JSON Pointer helpers (`SK-AR-02`).

use std::collections::BTreeSet;

use serde_json::{Map, Value};
pub use svrkit_core::canonical_json::{
    CanonicalJson, canonicalize_value, to_canonical_json, to_canonical_json_pretty,
};

/// Computes the deterministic lowercase SHA-256 hex digest of `value`'s compact canonical JSON.
pub fn canonical_openapi_sha256(value: &Value) -> Result<String, serde_json::Error> {
    svrkit_core::canonical_json_sha256(value)
}

/// Returns `true` when `existing` is absent or differs byte-for-byte from `expected_canonical`.
#[must_use]
pub fn evaluate_openapi_snapshot_drift(expected_canonical: &str, existing: Option<&str>) -> bool {
    existing != Some(expected_canonical)
}

#[cfg(any(feature = "fs", test))]
pub(crate) fn first_differing_line(expected: &str, actual: &str) -> Option<usize> {
    let mut exp_lines = expected.lines();
    let mut act_lines = actual.lines();
    let mut line_no = 1usize;
    loop {
        match (exp_lines.next(), act_lines.next()) {
            (Some(a), Some(b)) if a == b => {
                line_no += 1;
            }
            (None, None) => return None,
            _ => return Some(line_no),
        }
    }
}

// ---------- JSON Pointer RFC 6901 Helpers ----------

/// Error returned when decoding an RFC 6901 JSON Pointer reference token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum JsonPointerError {
    /// Escape sequence other than `~0` or `~1` was encountered.
    #[error("invalid RFC 6901 escape sequence (only `~0` and `~1` are valid)")]
    InvalidEscapeSequence,
    /// Trailing `~` without a following escape character.
    #[error("dangling `~` escape at end of JSON pointer token")]
    DanglingEscape,
}

/// Decodes a single RFC 6901 JSON Pointer reference token (`~1` -> `/`, `~0` -> `~`).
pub fn decode_json_pointer_token(token: &str) -> Result<String, JsonPointerError> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                Some(_) => return Err(JsonPointerError::InvalidEscapeSequence),
                None => return Err(JsonPointerError::DanglingEscape),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Encodes a single key segment as an RFC 6901 JSON Pointer token (`~` -> `~0`, `/` -> `~1`).
#[must_use]
pub fn encode_json_pointer_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}

/// Parses a local JSON pointer (`"#/a/b"` or `"#"`) into decoded path tokens.
pub(crate) fn parse_local_json_pointer(reference: &str) -> Result<Vec<String>, &'static str> {
    if reference == "#" {
        return Ok(Vec::new());
    }
    let Some(rest) = reference.strip_prefix("#/") else {
        return Err("local `$ref` must be `#` or start with `#/`");
    };
    let mut tokens = Vec::new();
    for raw_token in rest.split('/') {
        let decoded = decode_json_pointer_token(raw_token).map_err(|err| match err {
            JsonPointerError::InvalidEscapeSequence => {
                "invalid RFC 6901 escape sequence (only `~0` and `~1` are valid)"
            }
            JsonPointerError::DanglingEscape => "dangling `~` escape at end of JSON pointer token",
        })?;
        tokens.push(decoded);
    }
    Ok(tokens)
}

/// Resolves decoded JSON pointer tokens against `root`.
pub(crate) fn resolve_json_pointer_tokens<'a>(
    root: &'a Value,
    tokens: &[String],
) -> Option<&'a Value> {
    let mut current = root;
    for token in tokens {
        match current {
            Value::Object(map) => {
                current = map.get(token.as_str())?;
            }
            Value::Array(items) => {
                let idx = parse_rfc6901_array_index(token)?;
                current = items.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(current)
}

pub(crate) fn resolve_local_ref_chain<'a>(
    doc: &'a Value,
    mut current: &'a Value,
) -> Result<&'a Value, &'static str> {
    let mut visited = BTreeSet::new();
    while let Some(ref_val) = current.as_object().and_then(|obj| obj.get("$ref")) {
        let Some(ref_str) = ref_val.as_str() else {
            return Err("parameter `$ref` must be a string");
        };
        if !visited.insert(ref_str.to_owned()) {
            return Err("cyclic `$ref` chain while resolving parameter");
        }
        let tokens = parse_local_json_pointer(ref_str)?;
        current = resolve_json_pointer_tokens(doc, &tokens)
            .ok_or("dangling `$ref` while resolving parameter")?;
    }
    Ok(current)
}

pub(crate) fn sorted_object_entries(map: &Map<String, Value>) -> Vec<(&str, &Value)> {
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_unstable_by_key(|(a, _)| *a);
    entries
}

fn parse_rfc6901_array_index(token: &str) -> Option<usize> {
    if token == "0" {
        return Some(0);
    }
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<usize>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_openapi_snapshot_drift_and_diff_line_detect_changes() {
        let expected = "{\n  \"openapi\": \"3.1.0\"\n}\n";
        assert!(evaluate_openapi_snapshot_drift(expected, None));
        assert!(!evaluate_openapi_snapshot_drift(expected, Some(expected)));
        assert!(evaluate_openapi_snapshot_drift(
            expected,
            Some("{\n  \"openapi\": \"3.1.1\"\n}\n")
        ));
        assert_eq!(
            first_differing_line(expected, "{\n  \"openapi\": \"3.1.1\"\n}\n"),
            Some(2)
        );
        assert_eq!(first_differing_line(expected, expected), None);
    }
}

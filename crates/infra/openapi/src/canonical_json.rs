//! Pure deterministic canonical JSON serialization, SHA-256 hashing, snapshot drift evaluation,
//! and RFC 6901 JSON Pointer helpers (`SK-AR-02`).

use std::collections::BTreeSet;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

/// Wrapper that serializes any [`serde_json::Value`] with recursively lexicographically sorted
/// object keys, even when Cargo feature unification enables `serde_json/preserve_order`.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalJson<'a>(pub &'a Value);

impl Serialize for CanonicalJson<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0 {
            Value::Null => serializer.serialize_unit(),
            Value::Bool(b) => serializer.serialize_bool(*b),
            Value::Number(n) => n.serialize(serializer),
            Value::String(s) => serializer.serialize_str(s),
            Value::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&Self(item))?;
                }
                seq.end()
            }
            Value::Object(map) => {
                let mut ser_map = serializer.serialize_map(Some(map.len()))?;
                if map.keys().is_sorted() {
                    for (key, val) in map {
                        ser_map.serialize_entry(key, &Self(val))?;
                    }
                } else {
                    let mut entries: Vec<(&str, &Value)> =
                        map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                    entries.sort_unstable_by_key(|(a, _)| *a);
                    for (key, val) in entries {
                        ser_map.serialize_entry(key, &Self(val))?;
                    }
                }
                ser_map.end()
            }
        }
    }
}

/// Serializes `value` into deterministic compact canonical JSON with recursively sorted keys.
pub fn to_canonical_json(value: &Value) -> Result<String, serde_json::Error> {
    serde_json::to_string(&CanonicalJson(value))
}

/// Serializes `value` into deterministic pretty-printed canonical JSON with recursively sorted keys.
pub fn to_canonical_json_pretty(value: &Value) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&CanonicalJson(value))
}

/// Computes the deterministic lowercase SHA-256 hex digest of `value`'s compact canonical JSON.
pub fn canonical_openapi_sha256(value: &Value) -> Result<String, serde_json::Error> {
    let canonical = to_canonical_json(value)?;
    Ok(svrkit_core::crypto::sha256_hex(canonical.as_bytes()))
}

/// Rebuilds `value` with every nested JSON object inserted in sorted key order.
#[must_use]
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        Value::Object(map) => {
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_unstable_by_key(|(a, _)| *a);
            let mut out = Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.to_owned(), canonicalize_value(v));
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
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

/// Decodes a single RFC 6901 JSON Pointer reference token (`~1` -> `/`, `~0` -> `~`).
pub fn decode_json_pointer_token(token: &str) -> Result<String, &'static str> {
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                Some(_) => {
                    return Err("invalid RFC 6901 escape sequence (only `~0` and `~1` are valid)");
                }
                None => return Err("dangling `~` escape at end of JSON pointer token"),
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
        tokens.push(decode_json_pointer_token(raw_token)?);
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

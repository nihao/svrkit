//! Pure RFC 6901 JSON Pointer helpers, local `$ref` resolution, Path Item traversal, and
//! deterministic snapshot drift evaluation (`SK-AR-02`).

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::model::OpenApiHttpMethod;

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
            return Err("`$ref` must be a JSON string");
        };
        if !visited.insert(ref_str.to_owned()) {
            return Err("cyclic `$ref` chain");
        }
        let tokens = parse_local_json_pointer(ref_str)?;
        current = resolve_json_pointer_tokens(doc, &tokens).ok_or("dangling `$ref`")?;
    }
    Ok(current)
}

// ---------- Shared Path Item & Operation Traversal ----------

pub(crate) enum PathItemResolveError {
    NotObject,
    InvalidRef(&'static str),
}

pub(crate) enum PathItemOperationEntry<'a> {
    Standard {
        method: OpenApiHttpMethod,
        value: &'a Value,
    },
    InvalidAdditionalOperations {
        reason: String,
    },
    Additional {
        method: &'a str,
        value: &'a Value,
    },
}

/// Resolves a Path Item's local `$ref` chain (e.g. `#/components/pathItems/...`) with cycle
/// detection, merging OAS 3.1/3.2 sibling overrides cleanly from innermost to outermost.
pub(crate) fn resolve_path_item_object(
    doc: &Value,
    path_item_val: &Value,
) -> Result<Map<String, Value>, PathItemResolveError> {
    let Some(first_obj) = path_item_val.as_object() else {
        return Err(PathItemResolveError::NotObject);
    };
    if !first_obj.contains_key("$ref") {
        return Ok(first_obj.clone());
    }

    let mut chain: Vec<&Map<String, Value>> = Vec::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut current_obj = first_obj;

    loop {
        chain.push(current_obj);
        let Some(ref_val) = current_obj.get("$ref") else {
            break;
        };
        let Some(ref_str) = ref_val.as_str() else {
            return Err(PathItemResolveError::InvalidRef(
                "path item `$ref` must be a JSON string",
            ));
        };
        if !ref_str.starts_with('#') {
            return Err(PathItemResolveError::InvalidRef(
                "external path item `$ref` is disallowed (expected local `#/...` pointer)",
            ));
        }
        if !visited.insert(ref_str.to_owned()) {
            return Err(PathItemResolveError::InvalidRef(
                "cyclic `$ref` chain while resolving path item",
            ));
        }
        let tokens = parse_local_json_pointer(ref_str).map_err(PathItemResolveError::InvalidRef)?;
        let target = resolve_json_pointer_tokens(doc, &tokens).ok_or(
            PathItemResolveError::InvalidRef("dangling `$ref` while resolving path item"),
        )?;
        current_obj = target.as_object().ok_or(PathItemResolveError::InvalidRef(
            "path item `$ref` target must be a JSON object",
        ))?;
    }

    // Merge from innermost target to outermost referrer so sibling fields override target fields.
    let mut merged = Map::new();
    for layer in chain.into_iter().rev() {
        for (k, v) in layer {
            if k == "$ref" {
                continue;
            }
            if k == "additionalOperations"
                && let (Some(Value::Object(existing)), Value::Object(incoming)) =
                    (merged.get_mut("additionalOperations"), v)
            {
                for (method, op) in incoming {
                    existing.insert(method.clone(), op.clone());
                }
                continue;
            }
            merged.insert(k.clone(), v.clone());
        }
    }

    Ok(merged)
}

/// Collects all operations declared on a resolved Path Item in deterministic order:
/// first fixed OpenAPI 3.1 / 3.2 HTTP methods (`OpenApiHttpMethod::ALL`), followed by
/// OpenAPI 3.2 `additionalOperations` entries sorted by method token.
pub(crate) fn collect_path_item_operations(
    path_item: &Map<String, Value>,
) -> Vec<PathItemOperationEntry<'_>> {
    let mut entries = Vec::new();

    for method in OpenApiHttpMethod::ALL {
        if let Some(value) = path_item.get(method.as_oas_key()) {
            entries.push(PathItemOperationEntry::Standard { method, value });
        }
    }

    if let Some(additional_val) = path_item.get("additionalOperations") {
        let Some(additional_map) = additional_val.as_object() else {
            entries.push(PathItemOperationEntry::InvalidAdditionalOperations {
                reason: "`additionalOperations` must be a JSON object".to_owned(),
            });
            return entries;
        };

        for (custom_method, value) in sorted_object_entries(additional_map) {
            if custom_method.is_empty() || !custom_method.bytes().all(svrkit_core::is_rfc9110_tchar)
            {
                entries.push(PathItemOperationEntry::InvalidAdditionalOperations {
                    reason: format!(
                        "invalid HTTP method token `{custom_method}` in `additionalOperations`"
                    ),
                });
                continue;
            }
            entries.push(PathItemOperationEntry::Additional {
                method: custom_method,
                value,
            });
        }
    }

    entries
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

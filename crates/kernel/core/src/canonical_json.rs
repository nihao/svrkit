//! Pure deterministic RFC 8785-style canonical JSON serialization and SHA-256 hashing (`SK-AR-02`).

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::crypto::sha256_hex;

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
pub fn canonical_json_sha256(value: &Value) -> Result<String, serde_json::Error> {
    let canonical = to_canonical_json(value)?;
    Ok(sha256_hex(canonical.as_bytes()))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_nested_keys_and_hashes_deterministically() {
        let mut inner_a = Map::new();
        inner_a.insert("z".into(), Value::from(1));
        inner_a.insert("a".into(), Value::from(2));
        let mut root_a = Map::new();
        root_a.insert("b".into(), Value::Object(inner_a));
        root_a.insert("a".into(), Value::from(true));

        let mut inner_b = Map::new();
        inner_b.insert("a".into(), Value::from(2));
        inner_b.insert("z".into(), Value::from(1));
        let mut root_b = Map::new();
        root_b.insert("a".into(), Value::from(true));
        root_b.insert("b".into(), Value::Object(inner_b));

        let va = Value::Object(root_a);
        let vb = Value::Object(root_b);
        assert_eq!(
            to_canonical_json(&va).unwrap(),
            r#"{"a":true,"b":{"a":2,"z":1}}"#
        );
        assert_eq!(
            to_canonical_json(&va).unwrap(),
            to_canonical_json(&vb).unwrap()
        );
        assert_eq!(
            canonical_json_sha256(&va).unwrap(),
            canonical_json_sha256(&vb).unwrap()
        );
        assert_eq!(
            to_canonical_json(&canonicalize_value(&va)).unwrap(),
            to_canonical_json(&vb).unwrap()
        );
    }
}

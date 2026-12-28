//! Pure deterministic RFC 8785-style canonical JSON serialization and SHA-256 hashing (`SK-AR-02`).

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::crypto::{Sha256Writer, hex_lower};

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

/// Computes the deterministic raw 32-byte SHA-256 digest of `value`'s compact canonical JSON,
/// streaming directly into SHA-256 without allocating an intermediate JSON string.
pub fn canonical_json_sha256_bytes(value: &Value) -> Result<[u8; 32], serde_json::Error> {
    let mut writer = Sha256Writer::new();
    serde_json::to_writer(&mut writer, &CanonicalJson(value))?;
    Ok(writer.finalize_bytes())
}

/// Computes the deterministic lowercase SHA-256 hex digest of `value`'s compact canonical JSON,
/// streaming directly into SHA-256 without allocating an intermediate JSON string.
pub fn canonical_json_sha256(value: &Value) -> Result<String, serde_json::Error> {
    canonical_json_sha256_bytes(value).map(|bytes| hex_lower(&bytes))
}

/// Computes the deterministic raw 32-byte SHA-256 digest of any `Serialize` value's compact
/// canonical JSON with recursively lexicographically sorted object keys (immune to `HashMap`
/// iteration randomness, struct field declaration order, and `serde_json/preserve_order`).
pub fn canonical_serialize_sha256_bytes<T: Serialize>(
    value: &T,
) -> Result<[u8; 32], serde_json::Error> {
    let json_value = serde_json::to_value(value)?;
    canonical_json_sha256_bytes(&json_value)
}

/// Computes the deterministic 64-character lowercase SHA-256 hex digest of any `Serialize`
/// value's compact canonical JSON with recursively lexicographically sorted object keys.
pub fn canonical_serialize_sha256<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    canonical_serialize_sha256_bytes(value).map(|bytes| hex_lower(&bytes))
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
    use std::collections::HashMap;

    use crate::crypto::sha256;

    use super::*;

    #[derive(Serialize)]
    struct FieldOrderZFirst {
        z: u32,
        a: u32,
        nested: HashMap<String, i32>,
    }

    #[derive(Serialize)]
    struct FieldOrderAFirst {
        a: u32,
        nested: HashMap<String, i32>,
        z: u32,
    }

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
            canonical_json_sha256_bytes(&va).unwrap(),
            sha256(to_canonical_json(&va).unwrap().as_bytes())
        );
        assert_eq!(
            to_canonical_json(&canonicalize_value(&va)).unwrap(),
            to_canonical_json(&vb).unwrap()
        );
    }

    #[test]
    fn canonical_serialize_sha256_is_invariant_across_hashmap_and_field_order() {
        let mut map_a = HashMap::new();
        let mut map_b = HashMap::new();
        for i in 0..32_i32 {
            map_a.insert(format!("k{i:02}"), i);
        }
        for i in (0..32_i32).rev() {
            map_b.insert(format!("k{i:02}"), i);
        }

        let z_first = FieldOrderZFirst {
            z: 9,
            a: 1,
            nested: map_a,
        };
        let a_first = FieldOrderAFirst {
            a: 1,
            nested: map_b,
            z: 9,
        };

        assert_eq!(
            canonical_serialize_sha256(&z_first).unwrap(),
            canonical_serialize_sha256(&a_first).unwrap()
        );
        assert_eq!(
            canonical_serialize_sha256_bytes(&z_first).unwrap(),
            canonical_serialize_sha256_bytes(&a_first).unwrap()
        );
    }
}

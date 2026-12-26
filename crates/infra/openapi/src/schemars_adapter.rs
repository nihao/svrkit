//! Real `schemars` 0.8 schema normalization helpers targeting OpenAPI 3.1 (JSON Schema 2020-12).

use std::collections::BTreeMap;

use schemars::JsonSchema;
use schemars::r#gen::{SchemaGenerator, SchemaSettings};
use schemars::schema::RootSchema;
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::canonical_json::{canonicalize_value, to_canonical_json};

/// Errors produced while normalizing `schemars` 0.8 schemas or inserting them into an OpenAPI 3.1 doc.
#[derive(Debug, Error)]
pub enum SchemarsNormalizeError {
    /// Failed to convert a `RootSchema` into `serde_json::Value`.
    #[error("failed to serialize schemars RootSchema: {0}")]
    Serialize(#[from] serde_json::Error),
    /// Root schema serialized into a non-object JSON value.
    #[error("expected schemars RootSchema to serialize as a JSON object")]
    RootNotObject,
    /// Target OpenAPI document or its `components.schemas` container is malformed.
    #[error("invalid OpenAPI document target for schema insertion: {detail}")]
    InvalidTargetDocument { detail: String },
    /// Conflicting schema definition already exists under `components.schemas.{name}`.
    #[error("conflicting schema definition already exists at `components.schemas.{name}`")]
    ConflictingSchema { name: String },
}

/// Normalized OpenAPI 3.1 schema bundle extracted from a `schemars` 0.8 [`RootSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedSchemarsBundle {
    /// Schema title/name if declared on the root schema.
    pub root_name: Option<String>,
    /// Root JSON Schema normalized for OpenAPI 3.1 (without `$schema`, `definitions`, or `$defs`).
    pub root_schema: Value,
    /// Hoisted sub-schema definitions keyed by component schema name, each normalized for OpenAPI 3.1.
    pub definitions: BTreeMap<String, Value>,
}

/// Returns [`SchemaSettings`] tuned for OpenAPI 3.1 component schemas:
/// - `option_nullable = false`, `option_add_null_type = true` (JSON Schema 2020-12 nullable arrays)
/// - `definitions_path = "#/components/schemas/"`
/// - `meta_schema = None` (avoids embedding Draft-07 `$schema` inside component schemas)
#[must_use]
pub fn openapi_31_schema_settings() -> SchemaSettings {
    SchemaSettings::draft2019_09().with(|s| {
        s.option_nullable = false;
        s.option_add_null_type = true;
        s.definitions_path = "#/components/schemas/".to_owned();
        s.meta_schema = None;
    })
}

/// Constructs a [`SchemaGenerator`] using [`openapi_31_schema_settings`].
#[must_use]
pub fn openapi_31_generator() -> SchemaGenerator {
    openapi_31_schema_settings().into_generator()
}

/// Generates and normalizes an OpenAPI 3.1 schema bundle for any `T: schemars::JsonSchema`.
pub fn normalize_schema_for<T: JsonSchema>()
-> Result<NormalizedSchemarsBundle, SchemarsNormalizeError> {
    let root = openapi_31_generator().into_root_schema_for::<T>();
    normalize_root_schema(&root)
}

/// Normalizes any `schemars` 0.8 [`RootSchema`] (including default Draft-07 or `openapi3()` output)
/// into an OpenAPI 3.1 / JSON Schema 2020-12 [`NormalizedSchemarsBundle`].
///
/// Transformations performed:
/// - Strips Draft-07 / OAS 3.0 `$schema` keywords
/// - Extracts top-level `definitions` / `$defs` into `bundle.definitions`
/// - Rewrites `#/definitions/...` and `#/$defs/...` references to `#/components/schemas/...`
/// - Converts OAS 3.0 `nullable: true` into OpenAPI 3.1 nullable `type` arrays or `anyOf`
/// - Converts Draft-07 tuple `items: [...]` (+ `additionalItems`) into JSON Schema 2020-12 `prefixItems`
/// - Canonicalizes all nested object key ordering deterministically
pub fn normalize_root_schema(
    root: &RootSchema,
) -> Result<NormalizedSchemarsBundle, SchemarsNormalizeError> {
    let mut root_val = serde_json::to_value(root)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Err(SchemarsNormalizeError::RootNotObject);
    };

    root_obj.remove("$schema");
    let root_name = root_obj
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);

    let mut definitions = BTreeMap::new();
    for def_key in ["definitions", "$defs"] {
        if let Some(Value::Object(defs)) = root_obj.remove(def_key) {
            for (name, mut schema) in defs {
                normalize_schema_value(&mut schema);
                let canonical = canonicalize_value(&schema);
                if let Some(existing) = definitions.get(&name)
                    && to_canonical_json(existing)? != to_canonical_json(&canonical)?
                {
                    return Err(SchemarsNormalizeError::ConflictingSchema { name });
                }
                definitions.insert(name, canonical);
            }
        }
    }

    normalize_schema_value(&mut root_val);
    let root_schema = canonicalize_value(&root_val);

    Ok(NormalizedSchemarsBundle {
        root_name,
        root_schema,
        definitions,
    })
}

/// Inserts a [`NormalizedSchemarsBundle`] into `doc["components"]["schemas"]` atomically.
///
/// If `root_schema_name` is `Some(name)`, inserts `bundle.root_schema` under `name`; otherwise
/// inserts it under `bundle.root_name` when present. All `bundle.definitions` are inserted as well.
/// Identical schemas are deduplicated; conflicting schemas fail without mutating `doc`.
pub fn insert_normalized_schemas(
    doc: &mut Value,
    bundle: &NormalizedSchemarsBundle,
    root_schema_name: Option<&str>,
) -> Result<(), SchemarsNormalizeError> {
    let Some(root_obj) = doc.as_object() else {
        return Err(SchemarsNormalizeError::InvalidTargetDocument {
            detail: "OpenAPI document root must be a JSON object".to_owned(),
        });
    };

    if let Some(components) = root_obj.get("components") {
        let Some(comp_obj) = components.as_object() else {
            return Err(SchemarsNormalizeError::InvalidTargetDocument {
                detail: "`components` must be a JSON object".to_owned(),
            });
        };
        if let Some(schemas) = comp_obj.get("schemas")
            && !schemas.is_object()
        {
            return Err(SchemarsNormalizeError::InvalidTargetDocument {
                detail: "`components.schemas` must be a JSON object".to_owned(),
            });
        }
    }

    // Assemble complete candidate insertion set and validate all conflicts prior to mutating `doc`.
    let mut to_insert: BTreeMap<String, Value> = BTreeMap::new();
    for (name, schema) in &bundle.definitions {
        to_insert.insert(name.clone(), canonicalize_value(schema));
    }

    if let Some(name) = root_schema_name.or(bundle.root_name.as_deref()) {
        let canonical_root = canonicalize_value(&bundle.root_schema);
        if let Some(existing) = to_insert.get(name)
            && to_canonical_json(existing)? != to_canonical_json(&canonical_root)?
        {
            return Err(SchemarsNormalizeError::ConflictingSchema {
                name: name.to_owned(),
            });
        }
        to_insert.insert(name.to_owned(), canonical_root);
    }

    if let Some(existing_schemas) = root_obj
        .get("components")
        .and_then(Value::as_object)
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
    {
        for (name, incoming) in &to_insert {
            if let Some(existing) = existing_schemas.get(name)
                && to_canonical_json(existing)? != to_canonical_json(incoming)?
            {
                return Err(SchemarsNormalizeError::ConflictingSchema { name: name.clone() });
            }
        }
    }

    // Safe to mutate now that all conflict checks passed.
    let Some(root_mut) = doc.as_object_mut() else {
        return Err(SchemarsNormalizeError::InvalidTargetDocument {
            detail: "OpenAPI document root must be a JSON object".to_owned(),
        });
    };
    let components = root_mut
        .entry("components".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(comp_mut) = components.as_object_mut() else {
        return Err(SchemarsNormalizeError::InvalidTargetDocument {
            detail: "`components` must be a JSON object".to_owned(),
        });
    };
    let schemas = comp_mut
        .entry("schemas".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(schemas_mut) = schemas.as_object_mut() else {
        return Err(SchemarsNormalizeError::InvalidTargetDocument {
            detail: "`components.schemas` must be a JSON object".to_owned(),
        });
    };

    for (name, schema) in to_insert {
        schemas_mut.insert(name, schema);
    }

    Ok(())
}

fn normalize_schema_value(value: &mut Value) {
    match value {
        Value::Array(items) => {
            for item in items {
                normalize_schema_value(item);
            }
        }
        Value::Object(map) => {
            map.remove("$schema");

            // Rewrite local definition pointers to OpenAPI 3.1 component schema pointers.
            if let Some(Value::String(ref_str)) = map.get_mut("$ref") {
                if let Some(rest) = ref_str.strip_prefix("#/definitions/") {
                    *ref_str = format!("#/components/schemas/{rest}");
                } else if let Some(rest) = ref_str.strip_prefix("#/$defs/") {
                    *ref_str = format!("#/components/schemas/{rest}");
                }
            }

            // Convert Draft-07 tuple `items: [...]` + `additionalItems` -> 2020-12 `prefixItems`.
            if map.get("items").is_some_and(Value::is_array) {
                if let Some(tuple_items) = map.remove("items") {
                    map.insert("prefixItems".to_owned(), tuple_items);
                }
                if let Some(additional) = map.remove("additionalItems") {
                    map.insert("items".to_owned(), additional);
                }
            }

            // Normalize children first (handling keyed maps like `properties` cleanly).
            for (key, child) in map.iter_mut() {
                if matches!(key.as_str(), "example" | "const" | "default" | "enum") {
                    continue;
                }
                if matches!(
                    key.as_str(),
                    "properties" | "patternProperties" | "dependentSchemas"
                ) {
                    if let Value::Object(inner) = child {
                        for prop_schema in inner.values_mut() {
                            normalize_schema_value(prop_schema);
                        }
                    }
                    continue;
                }
                normalize_schema_value(child);
            }

            // Convert OAS 3.0 `nullable: true` -> OpenAPI 3.1 JSON Schema 2020-12 nullability.
            if let Some(nullable_val) = map.remove("nullable")
                && nullable_val == Value::Bool(true)
            {
                apply_oas31_nullable(map);
            }
        }
        _ => {}
    }
}

fn apply_oas31_nullable(map: &mut Map<String, Value>) {
    match map.get_mut("type") {
        Some(Value::String(ty)) => {
            if ty != "null" {
                let original = ty.clone();
                map.insert(
                    "type".to_owned(),
                    Value::Array(vec![
                        Value::String(original),
                        Value::String("null".to_owned()),
                    ]),
                );
            }
            return;
        }
        Some(Value::Array(types)) => {
            if !types.iter().any(|t| t.as_str() == Some("null")) {
                types.push(Value::String("null".to_owned()));
            }
            return;
        }
        _ => {}
    }

    if let Some(Value::Array(any_of)) = map.get_mut("anyOf") {
        if !any_of.iter().any(is_null_schema) {
            any_of.push(json!({ "type": "null" }));
        }
        return;
    }

    // Preserve descriptive annotation keys at the outer level and wrap the schema in `anyOf`.
    let mut outer = Map::new();
    for annotation_key in [
        "title",
        "description",
        "default",
        "deprecated",
        "readOnly",
        "writeOnly",
    ] {
        if let Some(v) = map.remove(annotation_key) {
            outer.insert(annotation_key.to_owned(), v);
        }
    }
    let inner = Value::Object(std::mem::take(map));
    outer.insert(
        "anyOf".to_owned(),
        Value::Array(vec![inner, json!({ "type": "null" })]),
    );
    *map = outer;
}

fn is_null_schema(value: &Value) -> bool {
    value.as_object().is_some_and(|obj| {
        obj.len() == 1 && obj.get("type").and_then(Value::as_str) == Some("null")
    })
}

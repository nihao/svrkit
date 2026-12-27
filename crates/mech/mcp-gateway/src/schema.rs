//! Pure MCP tool `inputSchema` strict-object normalizer and optional `utoipa` schema generator
//! enforcing `"additionalProperties": false` recursively for deterministic tool invocation.

#[cfg(feature = "utoipa")]
use serde_json::Map;
use serde_json::Value;
use thiserror::Error;

/// Errors returned when normalizing or generating a strict MCP tool `inputSchema`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolSchemaError {
    #[error("MCP tool inputSchema root must be a JSON object schema")]
    RootMustBeObject,
    #[error("failed to serialize utoipa schema into JSON")]
    SerializationFailed,
}

/// Normalizes a JSON Schema value in place so that the root schema and every nested object schema
/// explicitly set `"additionalProperties": false` for deterministic MCP tool invocation.
///
/// Also rewrites OpenAPI `#/components/schemas/<Name>` `$ref` pointers to self-contained JSON
/// Schema `#/$defs/<Name>` references when present.
pub fn normalize_strict_tool_schema(schema: &mut Value) -> Result<(), ToolSchemaError> {
    let Some(root_obj) = schema.as_object_mut() else {
        return Err(ToolSchemaError::RootMustBeObject);
    };
    if let Some(ty) = root_obj.get("type").and_then(Value::as_str)
        && ty != "object"
    {
        return Err(ToolSchemaError::RootMustBeObject);
    }
    if !root_obj.contains_key("type") {
        root_obj.insert("type".to_owned(), Value::String("object".to_owned()));
    }
    enforce_strict_node(schema);
    Ok(())
}

fn enforce_strict_node(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };

    if let Some(Value::String(ref_str)) = obj.get_mut("$ref")
        && let Some(rest) = ref_str.strip_prefix("#/components/schemas/")
    {
        *ref_str = format!("#/$defs/{rest}");
    }

    let is_object_schema = obj.get("type").and_then(Value::as_str) == Some("object")
        || obj
            .get("type")
            .and_then(Value::as_array)
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("object")))
        || obj.contains_key("properties");

    if is_object_schema {
        obj.insert("additionalProperties".to_owned(), Value::Bool(false));
    }

    if let Some(Value::Object(props)) = obj.get_mut("properties") {
        for prop_schema in props.values_mut() {
            enforce_strict_node(prop_schema);
        }
    }

    for map_key in ["$defs", "definitions", "patternProperties"] {
        if let Some(Value::Object(defs)) = obj.get_mut(map_key) {
            for def_schema in defs.values_mut() {
                enforce_strict_node(def_schema);
            }
        }
    }

    for single_key in ["items", "not", "if", "then", "else"] {
        if let Some(sub) = obj.get_mut(single_key) {
            enforce_strict_node(sub);
        }
    }

    for list_key in ["anyOf", "oneOf", "allOf", "prefixItems"] {
        if let Some(Value::Array(items)) = obj.get_mut(list_key) {
            for item in items {
                enforce_strict_node(item);
            }
        }
    }
}

/// Generates a self-contained, strict MCP Tool `inputSchema` JSON object from a [`utoipa::ToSchema`]
/// type, collecting nested referenced schemas under `$defs` and enforcing
/// `"additionalProperties": false` recursively on all object schemas.
#[cfg(feature = "utoipa")]
pub fn strict_tool_input_schema<T: utoipa::ToSchema>() -> Result<Value, ToolSchemaError> {
    let root_ref_or = T::schema();
    let mut root =
        serde_json::to_value(&root_ref_or).map_err(|_| ToolSchemaError::SerializationFailed)?;

    let mut nested = Vec::new();
    T::schemas(&mut nested);
    if !nested.is_empty()
        && let Some(root_obj) = root.as_object_mut()
    {
        let mut defs = Map::new();
        for (name, sub_schema) in nested {
            let sub_val = serde_json::to_value(&sub_schema)
                .map_err(|_| ToolSchemaError::SerializationFailed)?;
            defs.insert(name, sub_val);
        }
        if !defs.is_empty() {
            root_obj.insert("$defs".to_owned(), Value::Object(defs));
        }
    }

    normalize_strict_tool_schema(&mut root)?;
    Ok(root)
}

/// Converts a single [`utoipa::openapi::RefOr<utoipa::openapi::Schema>`] into a strict MCP Tool
/// `inputSchema` JSON value with `"additionalProperties": false` enforced recursively.
#[cfg(feature = "utoipa")]
pub fn strict_tool_input_schema_from_ref_or(
    schema: &utoipa::openapi::RefOr<utoipa::openapi::Schema>,
) -> Result<Value, ToolSchemaError> {
    let mut value =
        serde_json::to_value(schema).map_err(|_| ToolSchemaError::SerializationFailed)?;
    normalize_strict_tool_schema(&mut value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn normalize_strict_tool_schema_enforces_additional_properties_false_recursively()
    -> Result<(), ToolSchemaError> {
        let mut schema = json!({
            "type": "object",
            "properties": {
                "filter": {
                    "type": "object",
                    "properties": { "tag": { "type": "string" } }
                },
                "items": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": { "id": { "type": "integer" } }
                    }
                }
            },
            "$defs": {
                "Meta": {
                    "type": "object",
                    "properties": { "k": { "type": "string" } }
                }
            }
        });

        normalize_strict_tool_schema(&mut schema)?;
        assert_eq!(schema.get("additionalProperties"), Some(&json!(false)));
        assert_eq!(
            schema.pointer("/properties/filter/additionalProperties"),
            Some(&json!(false))
        );
        assert_eq!(
            schema.pointer("/properties/items/items/additionalProperties"),
            Some(&json!(false))
        );
        assert_eq!(
            schema.pointer("/$defs/Meta/additionalProperties"),
            Some(&json!(false))
        );

        let mut non_obj = json!({ "type": "string" });
        assert_eq!(
            normalize_strict_tool_schema(&mut non_obj),
            Err(ToolSchemaError::RootMustBeObject)
        );
        Ok(())
    }

    #[cfg(feature = "utoipa")]
    #[test]
    fn utoipa_strict_tool_input_schema_inlines_defs_and_forbids_additional_properties()
    -> Result<(), ToolSchemaError> {
        #[derive(utoipa::ToSchema)]
        #[expect(dead_code, reason = "schema derivation test fixture")]
        struct AddressInput {
            city: String,
        }

        #[derive(utoipa::ToSchema)]
        #[expect(dead_code, reason = "schema derivation test fixture")]
        struct CreateOrderInput {
            order_id: String,
            address: AddressInput,
        }

        let schema = strict_tool_input_schema::<CreateOrderInput>()?;
        assert_eq!(schema.get("type"), Some(&json!("object")));
        assert_eq!(schema.get("additionalProperties"), Some(&json!(false)));
        assert_eq!(
            schema.pointer("/properties/address/$ref"),
            Some(&json!("#/$defs/AddressInput"))
        );
        assert_eq!(
            schema.pointer("/$defs/AddressInput/additionalProperties"),
            Some(&json!(false))
        );
        Ok(())
    }
}

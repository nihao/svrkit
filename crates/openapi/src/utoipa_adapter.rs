//! Typed `utoipa` 6 OpenAPI document merger that rejects duplicate path methods and
//! conflicting schema/component definitions.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;
use utoipa::openapi::path::{PathItem, PathsMap};
use utoipa::openapi::{Components, OpenApi};

use crate::canonical_json::to_canonical_json;

/// Errors returned when merging typed [`utoipa::openapi::OpenApi`] fragments fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UtoipaMergeError {
    /// Two fragments declare the same HTTP method on the same path (or webhook).
    #[error("duplicate HTTP method `{method}` on `{path}`")]
    DuplicatePathMethod { path: String, method: String },
    /// Two fragments declare conflicting path-item level metadata on the same path.
    #[error("conflicting `{field}` on path item `{path}`")]
    ConflictingPathItem { path: String, field: &'static str },
    /// Two fragments declare different schema definitions under the same schema name.
    #[error("conflicting schema definition for `components.schemas.{name}`")]
    ConflictingSchema { name: String },
    /// Two fragments declare different security scheme definitions under the same name.
    #[error("conflicting security scheme definition for `components.securitySchemes.{name}`")]
    ConflictingSecurityScheme { name: String },
    /// Two fragments declare different reusable component definitions under the same section/name.
    #[error("conflicting component definition for `components.{section}.{name}`")]
    ConflictingComponent { section: &'static str, name: String },
    /// Two fragments declare the same tag name with conflicting metadata.
    #[error("conflicting tag metadata for tag `{name}`")]
    ConflictingTag { name: String },
    /// Serialization error while comparing definitions canonically.
    #[error("failed to serialize utoipa definition for conflict comparison: {detail}")]
    SerializeComparison { detail: String },
}

/// Fail-closed merger for [`utoipa::openapi::OpenApi`] documents.
///
/// Unlike [`utoipa::openapi::OpenApi::merge`] (which silently drops colliding operations and
/// schemas), [`UtoipaMerger`] rejects duplicate HTTP methods on the same path and conflicting
/// component/schema definitions, while deduplicating byte-for-byte identical reusable components.
/// Failed merges leave the accumulator unmodified.
#[derive(Clone)]
pub struct UtoipaMerger {
    doc: OpenApi,
}

impl std::fmt::Debug for UtoipaMerger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UtoipaMerger")
            .field("title", &self.doc.info.title)
            .field("version", &self.doc.info.version)
            .field("paths_count", &self.doc.paths.paths.len())
            .finish()
    }
}

impl UtoipaMerger {
    /// Starts a merger initialized with `base`.
    #[must_use]
    pub fn new(base: OpenApi) -> Self {
        Self { doc: base }
    }

    /// Merges `fragment` into the accumulated document atomically.
    ///
    /// On error, the existing accumulated document is left unchanged.
    pub fn merge(&mut self, fragment: OpenApi) -> Result<&mut Self, UtoipaMergeError> {
        let mut candidate = self.doc.clone();
        merge_into(&mut candidate, fragment)?;
        self.doc = candidate;
        Ok(self)
    }

    /// Merges a sequence of `fragments` atomically.
    ///
    /// If any fragment fails validation, the existing accumulated document is left unchanged.
    pub fn merge_all(
        &mut self,
        fragments: impl IntoIterator<Item = OpenApi>,
    ) -> Result<&mut Self, UtoipaMergeError> {
        let mut candidate = self.doc.clone();
        for fragment in fragments {
            merge_into(&mut candidate, fragment)?;
        }
        self.doc = candidate;
        Ok(self)
    }

    /// Borrows the accumulated [`OpenApi`] document.
    #[must_use]
    pub fn openapi(&self) -> &OpenApi {
        &self.doc
    }

    /// Consumes the merger and returns the merged [`OpenApi`] document.
    #[must_use]
    pub fn into_openapi(self) -> OpenApi {
        self.doc
    }

    /// Consumes the merger and serializes the merged [`OpenApi`] document into [`serde_json::Value`].
    pub fn into_json_value(self) -> Result<Value, serde_json::Error> {
        serde_json::to_value(self.doc)
    }
}

/// Merges `base` with all `fragments`, rejecting duplicate path methods and conflicting schemas.
pub fn merge_utoipa_documents(
    base: OpenApi,
    fragments: impl IntoIterator<Item = OpenApi>,
) -> Result<OpenApi, UtoipaMergeError> {
    let mut merger = UtoipaMerger::new(base);
    merger.merge_all(fragments)?;
    Ok(merger.into_openapi())
}

fn merge_into(target: &mut OpenApi, fragment: OpenApi) -> Result<(), UtoipaMergeError> {
    merge_paths_map(&mut target.paths.paths, fragment.paths.paths, "")?;

    if let Some(incoming_webhooks) = fragment.webhooks {
        let webhooks = target.webhooks.get_or_insert_default();
        merge_paths_map(&mut webhooks.paths, incoming_webhooks.paths, "webhooks:")?;
    }

    if let Some(incoming_components) = fragment.components {
        let components = target.components.get_or_insert_with(Components::new);
        merge_components(components, incoming_components)?;
    }

    if let Some(incoming_servers) = fragment.servers {
        let servers = target.servers.get_or_insert_with(Vec::new);
        for server in incoming_servers {
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }

    if let Some(incoming_security) = fragment.security {
        let security = target.security.get_or_insert_with(Vec::new);
        for requirement in incoming_security {
            if !security.contains(&requirement) {
                security.push(requirement);
            }
        }
    }

    if let Some(incoming_tags) = fragment.tags {
        let tags = target.tags.get_or_insert_with(Vec::new);
        for tag in incoming_tags {
            if let Some(existing) = tags.iter().find(|t| t.name == tag.name) {
                if !canonical_eq(existing, &tag)? {
                    return Err(UtoipaMergeError::ConflictingTag { name: tag.name });
                }
            } else {
                tags.push(tag);
            }
        }
    }

    Ok(())
}

fn merge_paths_map(
    target: &mut PathsMap<String, PathItem>,
    incoming: PathsMap<String, PathItem>,
    label_prefix: &str,
) -> Result<(), UtoipaMergeError> {
    for (path, item) in incoming {
        let display_path = if label_prefix.is_empty() {
            path.clone()
        } else {
            format!("{label_prefix}{path}")
        };
        if let Some(existing) = target.get_mut(&path) {
            merge_path_item(existing, item, &display_path)?;
        } else {
            target.insert(path, item);
        }
    }
    Ok(())
}

fn merge_path_item(
    existing: &mut PathItem,
    incoming: PathItem,
    path_label: &str,
) -> Result<(), UtoipaMergeError> {
    merge_optional_metadata(
        &mut existing.ref_path,
        incoming.ref_path,
        path_label,
        "$ref",
    )?;
    merge_optional_metadata(
        &mut existing.summary,
        incoming.summary,
        path_label,
        "summary",
    )?;
    merge_optional_metadata(
        &mut existing.description,
        incoming.description,
        path_label,
        "description",
    )?;
    merge_optional_metadata(
        &mut existing.servers,
        incoming.servers,
        path_label,
        "servers",
    )?;
    merge_optional_metadata(
        &mut existing.parameters,
        incoming.parameters,
        path_label,
        "parameters",
    )?;
    merge_optional_metadata(
        &mut existing.extensions,
        incoming.extensions,
        path_label,
        "extensions",
    )?;

    merge_method_slot(&mut existing.get, incoming.get, path_label, "GET")?;
    merge_method_slot(&mut existing.put, incoming.put, path_label, "PUT")?;
    merge_method_slot(&mut existing.post, incoming.post, path_label, "POST")?;
    merge_method_slot(&mut existing.delete, incoming.delete, path_label, "DELETE")?;
    merge_method_slot(
        &mut existing.options,
        incoming.options,
        path_label,
        "OPTIONS",
    )?;
    merge_method_slot(&mut existing.head, incoming.head, path_label, "HEAD")?;
    merge_method_slot(&mut existing.patch, incoming.patch, path_label, "PATCH")?;
    merge_method_slot(&mut existing.trace, incoming.trace, path_label, "TRACE")?;
    merge_method_slot(&mut existing.query, incoming.query, path_label, "QUERY")?;

    for (method, op) in incoming.additional_operations {
        if existing.additional_operations.contains_key(&method) {
            return Err(UtoipaMergeError::DuplicatePathMethod {
                path: path_label.to_owned(),
                method,
            });
        }
        existing.additional_operations.insert(method, op);
    }

    Ok(())
}

fn merge_optional_metadata<T: Serialize>(
    existing: &mut Option<T>,
    incoming: Option<T>,
    path_label: &str,
    field: &'static str,
) -> Result<(), UtoipaMergeError> {
    match (existing.as_ref(), incoming) {
        (Some(curr), Some(next)) => {
            if !canonical_eq(curr, &next)? {
                return Err(UtoipaMergeError::ConflictingPathItem {
                    path: path_label.to_owned(),
                    field,
                });
            }
        }
        (None, Some(next)) => {
            *existing = Some(next);
        }
        (_, None) => {}
    }
    Ok(())
}

fn merge_method_slot<T>(
    existing: &mut Option<T>,
    incoming: Option<T>,
    path_label: &str,
    method: &str,
) -> Result<(), UtoipaMergeError> {
    if let Some(op) = incoming {
        if existing.is_some() {
            return Err(UtoipaMergeError::DuplicatePathMethod {
                path: path_label.to_owned(),
                method: method.to_owned(),
            });
        }
        *existing = Some(op);
    }
    Ok(())
}

fn merge_components(target: &mut Components, incoming: Components) -> Result<(), UtoipaMergeError> {
    for (name, schema) in incoming.schemas {
        if let Some(existing) = target.schemas.get(&name) {
            if !canonical_eq(existing, &schema)? {
                return Err(UtoipaMergeError::ConflictingSchema { name });
            }
        } else {
            target.schemas.insert(name, schema);
        }
    }

    for (name, scheme) in incoming.security_schemes {
        if let Some(existing) = target.security_schemes.get(&name) {
            if !canonical_eq(existing, &scheme)? {
                return Err(UtoipaMergeError::ConflictingSecurityScheme { name });
            }
        } else {
            target.security_schemes.insert(name, scheme);
        }
    }

    merge_component_map(&mut target.responses, incoming.responses, "responses")?;
    merge_component_map(&mut target.parameters, incoming.parameters, "parameters")?;
    merge_component_map(&mut target.examples, incoming.examples, "examples")?;
    merge_component_map(
        &mut target.request_bodies,
        incoming.request_bodies,
        "requestBodies",
    )?;
    merge_component_map(&mut target.headers, incoming.headers, "headers")?;
    merge_component_map(&mut target.links, incoming.links, "links")?;
    merge_component_map(&mut target.callbacks, incoming.callbacks, "callbacks")?;
    merge_component_map(&mut target.path_items, incoming.path_items, "pathItems")?;
    merge_component_map(&mut target.media_types, incoming.media_types, "mediaTypes")?;

    Ok(())
}

fn merge_component_map<V: Serialize>(
    target: &mut BTreeMap<String, V>,
    incoming: BTreeMap<String, V>,
    section: &'static str,
) -> Result<(), UtoipaMergeError> {
    for (name, value) in incoming {
        if let Some(existing) = target.get(&name) {
            if !canonical_eq(existing, &value)? {
                return Err(UtoipaMergeError::ConflictingComponent { section, name });
            }
        } else {
            target.insert(name, value);
        }
    }
    Ok(())
}

fn canonical_eq<T: Serialize>(a: &T, b: &T) -> Result<bool, UtoipaMergeError> {
    let va = serde_json::to_value(a).map_err(|err| UtoipaMergeError::SerializeComparison {
        detail: err.to_string(),
    })?;
    let vb = serde_json::to_value(b).map_err(|err| UtoipaMergeError::SerializeComparison {
        detail: err.to_string(),
    })?;
    let ca = to_canonical_json(&va).map_err(|err| UtoipaMergeError::SerializeComparison {
        detail: err.to_string(),
    })?;
    let cb = to_canonical_json(&vb).map_err(|err| UtoipaMergeError::SerializeComparison {
        detail: err.to_string(),
    })?;
    Ok(ca == cb)
}

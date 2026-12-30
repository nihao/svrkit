//! Pure OpenAPI 3.1 / 3.2 structural audit kernel (`$ref` resolution, Path Item `$ref` &
//! `additionalOperations` traversal, orphan schema reachability, path parameter consistency,
//! and `operationId` uniqueness) (`SK-AR-02`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{Map, Value};

use crate::json_pointer::{
    PathItemOperationEntry, PathItemResolveError, collect_path_item_operations,
    encode_json_pointer_token, parse_local_json_pointer, resolve_json_pointer_tokens,
    resolve_local_ref_chain, resolve_path_item_object, sorted_object_entries,
};
use crate::model::{
    OpenApiAuditError, OpenApiAuditIssue, OpenApiAuditPolicy, OpenApiHttpMethod,
    extract_path_template_params, validate_path_syntax,
};

const VALID_PARAMETER_LOCATIONS: [&str; 4] = ["path", "query", "header", "cookie"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuditedMethod {
    Standard(OpenApiHttpMethod),
    Additional(String),
}

impl AuditedMethod {
    fn as_display_string(&self) -> String {
        match self {
            Self::Standard(m) => m.as_upper_str().to_owned(),
            Self::Additional(s) => s.clone(),
        }
    }
}

/// Performs a full OpenAPI 3.1.x structural audit using the default [`OpenApiAuditPolicy`].
pub fn audit_openapi_31(doc: &Value) -> Result<(), OpenApiAuditError> {
    audit_openapi_31_with_policy(doc, &OpenApiAuditPolicy::default())
}

/// Performs a full OpenAPI 3.1.x / 3.2.x structural audit governed by `policy`.
///
/// Validates:
/// - OpenAPI `3.1.<patch>` (and `3.2.<patch>` when enabled via [`OpenApiAuditPolicy::with_allow_openapi_32`])
///   version and required `info`/`paths` objects
/// - Path Item `$ref` chains against `#/components/pathItems/...` (with cycle detection and
///   sibling merging) across both `paths` and `webhooks`
/// - All fixed OpenAPI 3.1 / 3.2 HTTP methods (including `"query"`) as well as OpenAPI 3.2
///   `"additionalOperations"` maps
/// - Local `$ref` resolution (including nested refs, recursive cycles, and RFC 6901 escapes)
/// - Unreachable orphan schemas under `components.schemas` (when enabled by `policy`)
/// - Path syntax, optional `kebab-case` static segment enforcement, and path-level/operation-level
///   parameter inheritance, override, `required: true`, and bidirectional `{template}` consistency
/// - Globally unique, non-empty `operationId` across all operations
pub fn audit_openapi_31_with_policy(
    doc: &Value,
    policy: &OpenApiAuditPolicy,
) -> Result<(), OpenApiAuditError> {
    let mut issues = Vec::new();

    let Some(root) = doc.as_object() else {
        issues.push(OpenApiAuditIssue::RootNotObject);
        return Err(OpenApiAuditError::new(issues));
    };

    check_version(root, policy, &mut issues);
    check_info(root, &mut issues);
    check_components_structure(root, &mut issues);

    let mut operation_ids: BTreeMap<String, (String, AuditedMethod)> = BTreeMap::new();

    match root.get("paths") {
        Some(Value::Object(paths)) => {
            audit_paths(doc, paths, policy, &mut operation_ids, &mut issues);
        }
        Some(_) => issues.push(OpenApiAuditIssue::MissingOrInvalidPaths {
            detail: "`paths` must be a JSON object".to_owned(),
        }),
        None => issues.push(OpenApiAuditIssue::MissingOrInvalidPaths {
            detail: "missing required object field `paths`".to_owned(),
        }),
    }

    if let Some(webhooks_val) = root.get("webhooks") {
        match webhooks_val {
            Value::Object(webhooks) => {
                audit_webhooks(doc, webhooks, &mut operation_ids, &mut issues);
            }
            _ => issues.push(OpenApiAuditIssue::InvalidWebhooks {
                detail: "`webhooks` must be a JSON object".to_owned(),
            }),
        }
    }

    audit_refs_and_orphans(doc, root, policy, &mut issues);

    if issues.is_empty() {
        Ok(())
    } else {
        Err(OpenApiAuditError::new(issues))
    }
}

fn is_valid_patch_suffix(rest: &str) -> bool {
    let patch_part = rest.split(['-', '+']).next().unwrap_or("");
    !patch_part.is_empty() && patch_part.bytes().all(|b| b.is_ascii_digit())
}

fn is_allowed_oas_version(version: &str, policy: &OpenApiAuditPolicy) -> bool {
    if let Some(rest) = version.strip_prefix("3.1.") {
        return is_valid_patch_suffix(rest);
    }
    if policy.allow_openapi_32()
        && let Some(rest) = version.strip_prefix("3.2.")
    {
        return is_valid_patch_suffix(rest);
    }
    false
}

fn check_version(
    root: &Map<String, Value>,
    policy: &OpenApiAuditPolicy,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    match root.get("openapi") {
        Some(Value::String(version)) if is_allowed_oas_version(version, policy) => {}
        Some(Value::String(version)) => {
            issues.push(OpenApiAuditIssue::MissingOrInvalidVersion {
                found: Some(version.clone()),
            });
        }
        Some(other) => {
            issues.push(OpenApiAuditIssue::MissingOrInvalidVersion {
                found: Some(other.to_string()),
            });
        }
        None => {
            issues.push(OpenApiAuditIssue::MissingOrInvalidVersion { found: None });
        }
    }
}

fn check_info(root: &Map<String, Value>, issues: &mut Vec<OpenApiAuditIssue>) {
    let Some(info_val) = root.get("info") else {
        issues.push(OpenApiAuditIssue::MissingOrInvalidInfo {
            detail: "missing required object field `info`".to_owned(),
        });
        return;
    };
    let Some(info) = info_val.as_object() else {
        issues.push(OpenApiAuditIssue::MissingOrInvalidInfo {
            detail: "`info` must be a JSON object".to_owned(),
        });
        return;
    };
    match info.get("title").and_then(Value::as_str) {
        Some(title) if !title.trim().is_empty() => {}
        _ => issues.push(OpenApiAuditIssue::MissingOrInvalidInfo {
            detail: "missing or empty required string field `info.title`".to_owned(),
        }),
    }
    match info.get("version").and_then(Value::as_str) {
        Some(version) if !version.trim().is_empty() => {}
        _ => issues.push(OpenApiAuditIssue::MissingOrInvalidInfo {
            detail: "missing or empty required string field `info.version`".to_owned(),
        }),
    }
}

fn check_components_structure(root: &Map<String, Value>, issues: &mut Vec<OpenApiAuditIssue>) {
    let Some(components_val) = root.get("components") else {
        return;
    };
    let Some(components) = components_val.as_object() else {
        issues.push(OpenApiAuditIssue::InvalidComponents {
            detail: "`components` must be a JSON object".to_owned(),
        });
        return;
    };

    for section in [
        "schemas",
        "responses",
        "parameters",
        "examples",
        "requestBodies",
        "headers",
        "securitySchemes",
        "links",
        "callbacks",
        "pathItems",
        "mediaTypes",
    ] {
        if let Some(val) = components.get(section)
            && !val.is_object()
        {
            issues.push(OpenApiAuditIssue::InvalidComponents {
                detail: format!("`components.{section}` must be a JSON object"),
            });
        }
    }
}

fn is_kebab_case_segment(segment: &str) -> bool {
    if segment.is_empty() || segment.starts_with('-') || segment.ends_with('-') {
        return false;
    }
    let mut prev_hyphen = false;
    for b in segment.bytes() {
        if b == b'-' {
            if prev_hyphen {
                return false;
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    true
}

fn audit_paths(
    doc: &Value,
    paths: &Map<String, Value>,
    policy: &OpenApiAuditPolicy,
    operation_ids: &mut BTreeMap<String, (String, AuditedMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    for (path, path_item_val) in sorted_object_entries(paths) {
        let template_params = match validate_path_syntax(path) {
            Ok(()) => extract_path_template_params(path).unwrap_or_default(),
            Err(reason) => {
                issues.push(OpenApiAuditIssue::InvalidPathKey {
                    path: path.to_owned(),
                    reason: reason.to_owned(),
                });
                Vec::new()
            }
        };

        if policy.require_kebab_case_paths() && !policy.kebab_case_exempt_paths().contains(path) {
            for segment in path.split('/').skip(1) {
                if segment.is_empty() || (segment.starts_with('{') && segment.ends_with('}')) {
                    continue;
                }
                if !segment.contains('{')
                    && !segment.contains('}')
                    && !is_kebab_case_segment(segment)
                {
                    issues.push(OpenApiAuditIssue::NonKebabCasePathSegment {
                        path: path.to_owned(),
                        segment: segment.to_owned(),
                    });
                }
            }
        }

        let path_item = match resolve_path_item_object(doc, path_item_val) {
            Ok(map) => map,
            Err(PathItemResolveError::NotObject) => {
                issues.push(OpenApiAuditIssue::PathItemNotObject {
                    path: path.to_owned(),
                });
                continue;
            }
            Err(PathItemResolveError::InvalidRef(reason)) => {
                issues.push(OpenApiAuditIssue::InvalidPathItemRef {
                    path: path.to_owned(),
                    reason: reason.to_owned(),
                });
                continue;
            }
        };

        let template_set: BTreeSet<&str> = template_params.iter().map(String::as_str).collect();
        let path_level_params = parse_parameter_list(
            doc,
            path_item.get("parameters"),
            path,
            None,
            &template_set,
            issues,
        );

        for entry in collect_path_item_operations(&path_item) {
            match entry {
                PathItemOperationEntry::Standard { method, value } => {
                    let Some(op_obj) = value.as_object() else {
                        issues.push(OpenApiAuditIssue::OperationNotObject {
                            path: path.to_owned(),
                            method,
                        });
                        continue;
                    };
                    let audited_method = AuditedMethod::Standard(method);
                    audit_path_operation(
                        doc,
                        op_obj,
                        path,
                        &audited_method,
                        &template_params,
                        &template_set,
                        &path_level_params,
                        policy,
                        operation_ids,
                        issues,
                    );
                }
                PathItemOperationEntry::InvalidAdditionalOperations { reason } => {
                    issues.push(OpenApiAuditIssue::InvalidAdditionalOperations {
                        path: path.to_owned(),
                        reason,
                    });
                }
                PathItemOperationEntry::Additional { method, value } => {
                    let Some(op_obj) = value.as_object() else {
                        issues.push(OpenApiAuditIssue::AdditionalOperationNotObject {
                            path: path.to_owned(),
                            method: method.to_owned(),
                        });
                        continue;
                    };
                    let audited_method = AuditedMethod::Additional(method.to_owned());
                    audit_path_operation(
                        doc,
                        op_obj,
                        path,
                        &audited_method,
                        &template_params,
                        &template_set,
                        &path_level_params,
                        policy,
                        operation_ids,
                        issues,
                    );
                }
            }
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal single-call helper sharing immutable path audit context"
)]
fn audit_path_operation(
    doc: &Value,
    op_obj: &Map<String, Value>,
    path: &str,
    method: &AuditedMethod,
    template_params: &[String],
    template_set: &BTreeSet<&str>,
    path_level_params: &BTreeSet<(String, String)>,
    policy: &OpenApiAuditPolicy,
    operation_ids: &mut BTreeMap<String, (String, AuditedMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    check_operation_id(op_obj, path, method, operation_ids, issues);

    let op_params = parse_parameter_list(
        doc,
        op_obj.get("parameters"),
        path,
        Some(method),
        template_set,
        issues,
    );

    for template_param in template_params {
        let path_key = (template_param.clone(), "path".to_owned());
        if !path_level_params.contains(&path_key) && !op_params.contains(&path_key) {
            match method {
                AuditedMethod::Standard(std_method) => {
                    issues.push(OpenApiAuditIssue::MissingPathParameter {
                        path: path.to_owned(),
                        method: *std_method,
                        parameter: template_param.clone(),
                    });
                }
                AuditedMethod::Additional(custom_method) => {
                    issues.push(OpenApiAuditIssue::MissingAdditionalPathParameter {
                        path: path.to_owned(),
                        method: custom_method.clone(),
                        parameter: template_param.clone(),
                    });
                }
            }
        }
    }

    if policy.forbid_untyped_object_schemas() {
        check_operation_untyped_object_schemas(
            doc,
            op_obj,
            path,
            &method.as_display_string(),
            issues,
        );
    }
}

fn is_bare_untyped_object_schema(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    if obj.contains_key("$ref")
        || obj.contains_key("properties")
        || obj.contains_key("additionalProperties")
        || obj.contains_key("oneOf")
        || obj.contains_key("anyOf")
        || obj.contains_key("allOf")
    {
        return false;
    }
    matches!(obj.get("type"), Some(Value::String(t)) if t == "object")
}

fn check_operation_untyped_object_schemas(
    doc: &Value,
    op_obj: &Map<String, Value>,
    path: &str,
    method_label: &str,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    if let Some(rb_val) = op_obj.get("requestBody")
        && let Ok(resolved_rb) = resolve_local_ref_chain(doc, rb_val)
        && let Some(content) = resolved_rb.get("content").and_then(Value::as_object)
    {
        for (media_type, media_val) in sorted_object_entries(content) {
            if let Ok(resolved_media) = resolve_local_ref_chain(doc, media_val)
                && let Some(schema) = resolved_media.get("schema")
                && is_bare_untyped_object_schema(schema)
            {
                issues.push(OpenApiAuditIssue::UntypedObjectSchema {
                    location: format!("{method_label} {path} requestBody[{media_type}]"),
                });
            }
        }
    }

    if let Some(responses) = op_obj.get("responses").and_then(Value::as_object) {
        for (status, resp_val) in sorted_object_entries(responses) {
            if let Ok(resolved_resp) = resolve_local_ref_chain(doc, resp_val)
                && let Some(content) = resolved_resp.get("content").and_then(Value::as_object)
            {
                for (media_type, media_val) in sorted_object_entries(content) {
                    if let Ok(resolved_media) = resolve_local_ref_chain(doc, media_val)
                        && let Some(schema) = resolved_media.get("schema")
                        && is_bare_untyped_object_schema(schema)
                    {
                        issues.push(OpenApiAuditIssue::UntypedObjectSchema {
                            location: format!(
                                "{method_label} {path} response[{status}][{media_type}]"
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn audit_webhooks(
    doc: &Value,
    webhooks: &Map<String, Value>,
    operation_ids: &mut BTreeMap<String, (String, AuditedMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    for (name, item_val) in sorted_object_entries(webhooks) {
        let webhook_path = format!("webhooks.{name}");
        let item_obj = match resolve_path_item_object(doc, item_val) {
            Ok(map) => map,
            Err(PathItemResolveError::NotObject) => {
                issues.push(OpenApiAuditIssue::PathItemNotObject { path: webhook_path });
                continue;
            }
            Err(PathItemResolveError::InvalidRef(reason)) => {
                issues.push(OpenApiAuditIssue::InvalidPathItemRef {
                    path: webhook_path,
                    reason: reason.to_owned(),
                });
                continue;
            }
        };

        for entry in collect_path_item_operations(&item_obj) {
            match entry {
                PathItemOperationEntry::Standard { method, value } => {
                    let Some(op_obj) = value.as_object() else {
                        issues.push(OpenApiAuditIssue::OperationNotObject {
                            path: webhook_path.clone(),
                            method,
                        });
                        continue;
                    };
                    check_operation_id(
                        op_obj,
                        &webhook_path,
                        &AuditedMethod::Standard(method),
                        operation_ids,
                        issues,
                    );
                }
                PathItemOperationEntry::InvalidAdditionalOperations { reason } => {
                    issues.push(OpenApiAuditIssue::InvalidAdditionalOperations {
                        path: webhook_path.clone(),
                        reason,
                    });
                }
                PathItemOperationEntry::Additional { method, value } => {
                    let Some(op_obj) = value.as_object() else {
                        issues.push(OpenApiAuditIssue::AdditionalOperationNotObject {
                            path: webhook_path.clone(),
                            method: method.to_owned(),
                        });
                        continue;
                    };
                    check_operation_id(
                        op_obj,
                        &webhook_path,
                        &AuditedMethod::Additional(method.to_owned()),
                        operation_ids,
                        issues,
                    );
                }
            }
        }
    }
}

fn check_operation_id(
    op_obj: &Map<String, Value>,
    path: &str,
    method: &AuditedMethod,
    operation_ids: &mut BTreeMap<String, (String, AuditedMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    match op_obj.get("operationId").and_then(Value::as_str) {
        Some(op_id) if !op_id.trim().is_empty() => {
            if let Some((first_path, first_method)) = operation_ids.get(op_id) {
                match (first_method, method) {
                    (AuditedMethod::Standard(first_m), AuditedMethod::Standard(dup_m)) => {
                        issues.push(OpenApiAuditIssue::DuplicateOperationId {
                            operation_id: op_id.to_owned(),
                            first_path: first_path.clone(),
                            first_method: *first_m,
                            duplicate_path: path.to_owned(),
                            duplicate_method: *dup_m,
                        });
                    }
                    _ => {
                        issues.push(OpenApiAuditIssue::DuplicateAdditionalOperationId {
                            operation_id: op_id.to_owned(),
                            first_path: first_path.clone(),
                            first_method: first_method.as_display_string(),
                            duplicate_path: path.to_owned(),
                            duplicate_method: method.as_display_string(),
                        });
                    }
                }
            } else {
                operation_ids.insert(op_id.to_owned(), (path.to_owned(), method.clone()));
            }
        }
        _ => match method {
            AuditedMethod::Standard(std_method) => {
                issues.push(OpenApiAuditIssue::MissingOrEmptyOperationId {
                    path: path.to_owned(),
                    method: *std_method,
                });
            }
            AuditedMethod::Additional(custom_method) => {
                issues.push(OpenApiAuditIssue::MissingOrEmptyAdditionalOperationId {
                    path: path.to_owned(),
                    method: custom_method.clone(),
                });
            }
        },
    }
}

fn push_invalid_parameters_issue(
    issues: &mut Vec<OpenApiAuditIssue>,
    path: &str,
    method: Option<&AuditedMethod>,
    reason: String,
) {
    match method {
        Some(AuditedMethod::Additional(custom)) => {
            issues.push(OpenApiAuditIssue::InvalidAdditionalParametersField {
                path: path.to_owned(),
                method: custom.clone(),
                reason,
            });
        }
        Some(AuditedMethod::Standard(std_m)) => {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method: Some(*std_m),
                reason,
            });
        }
        None => {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method: None,
                reason,
            });
        }
    }
}

fn push_duplicate_parameter_issue(
    issues: &mut Vec<OpenApiAuditIssue>,
    path: &str,
    method: Option<&AuditedMethod>,
    name: String,
    location: String,
) {
    match method {
        Some(AuditedMethod::Additional(custom)) => {
            issues.push(OpenApiAuditIssue::DuplicateAdditionalParameter {
                path: path.to_owned(),
                method: custom.clone(),
                name,
                location,
            });
        }
        Some(AuditedMethod::Standard(std_m)) => {
            issues.push(OpenApiAuditIssue::DuplicateParameter {
                path: path.to_owned(),
                method: Some(*std_m),
                name,
                location,
            });
        }
        None => {
            issues.push(OpenApiAuditIssue::DuplicateParameter {
                path: path.to_owned(),
                method: None,
                name,
                location,
            });
        }
    }
}

fn push_invalid_path_param_issue(
    issues: &mut Vec<OpenApiAuditIssue>,
    path: &str,
    method: Option<&AuditedMethod>,
    name: String,
    reason: String,
) {
    match method {
        Some(AuditedMethod::Additional(custom)) => {
            issues.push(OpenApiAuditIssue::InvalidAdditionalPathParameter {
                path: path.to_owned(),
                method: custom.clone(),
                name,
                reason,
            });
        }
        Some(AuditedMethod::Standard(std_m)) => {
            issues.push(OpenApiAuditIssue::InvalidPathParameter {
                path: path.to_owned(),
                method: Some(*std_m),
                name,
                reason,
            });
        }
        None => {
            issues.push(OpenApiAuditIssue::InvalidPathParameter {
                path: path.to_owned(),
                method: None,
                name,
                reason,
            });
        }
    }
}

fn push_extra_path_param_issue(
    issues: &mut Vec<OpenApiAuditIssue>,
    path: &str,
    method: Option<&AuditedMethod>,
    parameter: String,
) {
    match method {
        Some(AuditedMethod::Additional(custom)) => {
            issues.push(OpenApiAuditIssue::ExtraAdditionalPathParameter {
                path: path.to_owned(),
                method: custom.clone(),
                parameter,
            });
        }
        Some(AuditedMethod::Standard(std_m)) => {
            issues.push(OpenApiAuditIssue::ExtraPathParameter {
                path: path.to_owned(),
                method: Some(*std_m),
                parameter,
            });
        }
        None => {
            issues.push(OpenApiAuditIssue::ExtraPathParameter {
                path: path.to_owned(),
                method: None,
                parameter,
            });
        }
    }
}

fn parse_parameter_list(
    doc: &Value,
    raw_params: Option<&Value>,
    path: &str,
    method: Option<&AuditedMethod>,
    template_params: &BTreeSet<&str>,
    issues: &mut Vec<OpenApiAuditIssue>,
) -> BTreeSet<(String, String)> {
    let mut parsed = BTreeSet::new();
    let Some(params_val) = raw_params else {
        return parsed;
    };
    let Some(items) = params_val.as_array() else {
        push_invalid_parameters_issue(
            issues,
            path,
            method,
            "`parameters` must be a JSON array".to_owned(),
        );
        return parsed;
    };

    for (idx, item) in items.iter().enumerate() {
        let resolved = match resolve_local_ref_chain(doc, item) {
            Ok(v) => v,
            Err(reason) => {
                push_invalid_parameters_issue(
                    issues,
                    path,
                    method,
                    format!("parameter[{idx}]: {reason}"),
                );
                continue;
            }
        };

        let Some(obj) = resolved.as_object() else {
            push_invalid_parameters_issue(
                issues,
                path,
                method,
                format!("parameter[{idx}] must be a JSON object"),
            );
            continue;
        };

        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            push_invalid_parameters_issue(
                issues,
                path,
                method,
                format!("parameter[{idx}] requires a non-empty string `name`"),
            );
            continue;
        };

        let Some(location) = obj.get("in").and_then(Value::as_str) else {
            push_invalid_parameters_issue(
                issues,
                path,
                method,
                format!("parameter `{name}` requires a string `in` field"),
            );
            continue;
        };

        if !VALID_PARAMETER_LOCATIONS.contains(&location) {
            push_invalid_parameters_issue(
                issues,
                path,
                method,
                format!(
                    "parameter `{name}` has unsupported `in` value `{location}` (expected path|query|header|cookie)"
                ),
            );
            continue;
        }

        let key = (name.to_owned(), location.to_owned());
        if parsed.contains(&key) {
            push_duplicate_parameter_issue(
                issues,
                path,
                method,
                name.to_owned(),
                location.to_owned(),
            );
            continue;
        }

        let required = match obj.get("required") {
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                push_invalid_path_param_issue(
                    issues,
                    path,
                    method,
                    name.to_owned(),
                    "`required` must be a boolean".to_owned(),
                );
                false
            }
            None => false,
        };

        if location == "path" {
            if !required {
                push_invalid_path_param_issue(
                    issues,
                    path,
                    method,
                    name.to_owned(),
                    "path parameter must explicitly set `required: true`".to_owned(),
                );
            }
            if !template_params.contains(name) {
                push_extra_path_param_issue(issues, path, method, name.to_owned());
            }
        }

        parsed.insert(key);
    }

    parsed
}

// ---------- `$ref` Validation & Reachability Analysis ----------

#[derive(Debug)]
struct FoundRef {
    pointer: String,
    reference: Option<String>,
}

fn collect_refs_in_value(value: &Value, pointer: &str, out: &mut Vec<FoundRef>) {
    match value {
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_ptr = format!("{pointer}/{idx}");
                collect_refs_in_value(item, &child_ptr, out);
            }
        }
        Value::Object(map) => {
            for (key, val) in sorted_object_entries(map) {
                let encoded = encode_json_pointer_token(key);
                let child_ptr = format!("{pointer}/{encoded}");

                if key == "$ref" {
                    out.push(FoundRef {
                        pointer: child_ptr,
                        reference: val.as_str().map(ToOwned::to_owned),
                    });
                    continue;
                }

                // Skip raw JSON data literal keywords where `$ref` is user data, not an OAS reference.
                if matches!(key, "example" | "const" | "default" | "enum") {
                    continue;
                }

                // Handle `examples`:
                // - JSON Schema 2020-12 `examples: [...]` holds raw literal values -> skip.
                // - OpenAPI `examples: { "<name>": ExampleObject | ReferenceObject }` -> validate
                //   ReferenceObject `$ref`s while skipping raw payload data inside
                //   `ExampleObject.value` / `dataValue` / `serializedValue`.
                if key == "examples" {
                    if let Value::Object(examples_map) = val {
                        for (ex_name, ex_val) in sorted_object_entries(examples_map) {
                            let ex_ptr =
                                format!("{child_ptr}/{}", encode_json_pointer_token(ex_name));
                            collect_refs_in_example_object(ex_val, &ex_ptr, out);
                        }
                    }
                    continue;
                }

                // Inside keyed schema maps (`properties`, `patternProperties`, `dependentSchemas`,
                // `$defs`, `definitions`), immediate keys are user-defined names rather than OAS keywords.
                if matches!(
                    key,
                    "properties"
                        | "patternProperties"
                        | "dependentSchemas"
                        | "$defs"
                        | "definitions"
                ) {
                    if let Value::Object(inner) = val {
                        for (prop_name, prop_schema) in sorted_object_entries(inner) {
                            let prop_ptr =
                                format!("{child_ptr}/{}", encode_json_pointer_token(prop_name));
                            collect_refs_in_value(prop_schema, &prop_ptr, out);
                        }
                    }
                    continue;
                }

                collect_refs_in_value(val, &child_ptr, out);
            }
        }
        _ => {}
    }
}

fn collect_refs_in_example_object(value: &Value, pointer: &str, out: &mut Vec<FoundRef>) {
    let Some(map) = value.as_object() else {
        return;
    };
    for (key, val) in sorted_object_entries(map) {
        // Raw user example payloads inside ExampleObject must never be treated as OpenAPI `$ref`s.
        if matches!(key, "value" | "dataValue" | "serializedValue") {
            continue;
        }
        let child_ptr = format!("{pointer}/{}", encode_json_pointer_token(key));
        if key == "$ref" {
            out.push(FoundRef {
                pointer: child_ptr,
                reference: val.as_str().map(ToOwned::to_owned),
            });
        } else {
            collect_refs_in_value(val, &child_ptr, out);
        }
    }
}

fn audit_refs_and_orphans(
    doc: &Value,
    root: &Map<String, Value>,
    policy: &OpenApiAuditPolicy,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    // Phase 1: Validate every `$ref` anywhere in the document (including inside components).
    let mut all_refs = Vec::new();
    collect_refs_in_value(doc, "#", &mut all_refs);

    for found in &all_refs {
        let Some(ref_str) = found.reference.as_deref() else {
            issues.push(OpenApiAuditIssue::InvalidRef {
                pointer: found.pointer.clone(),
                reference: "<non-string>".to_owned(),
                reason: "`$ref` value must be a JSON string".to_owned(),
            });
            continue;
        };

        if ref_str.is_empty() {
            issues.push(OpenApiAuditIssue::InvalidRef {
                pointer: found.pointer.clone(),
                reference: String::new(),
                reason: "`$ref` must not be empty".to_owned(),
            });
            continue;
        }

        if ref_str.starts_with('#') {
            match parse_local_json_pointer(ref_str) {
                Ok(tokens) => {
                    if resolve_json_pointer_tokens(doc, &tokens).is_none() {
                        issues.push(OpenApiAuditIssue::DanglingRef {
                            pointer: found.pointer.clone(),
                            reference: ref_str.to_owned(),
                        });
                    }
                }
                Err(reason) => {
                    issues.push(OpenApiAuditIssue::InvalidRef {
                        pointer: found.pointer.clone(),
                        reference: ref_str.to_owned(),
                        reason: reason.to_owned(),
                    });
                }
            }
        } else if !policy.allow_external_refs() {
            issues.push(OpenApiAuditIssue::InvalidRef {
                pointer: found.pointer.clone(),
                reference: ref_str.to_owned(),
                reason: "non-local `$ref` is disallowed by policy (expected local `#/...` pointer)"
                    .to_owned(),
            });
        }
    }

    if !policy.check_orphan_schemas() {
        return;
    }

    let Some(schemas_map) = root
        .get("components")
        .and_then(Value::as_object)
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
    else {
        return;
    };

    // Phase 2: Reachability BFS from `paths` and `webhooks`, cycle-safe via `visited_targets`.
    let mut visited_targets: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut reachable_schemas: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(&Value, String)> = VecDeque::new();

    if let Some(paths) = root.get("paths") {
        queue.push_back((paths, "#/paths".to_owned()));
    }
    if let Some(webhooks) = root.get("webhooks") {
        queue.push_back((webhooks, "#/webhooks".to_owned()));
    }

    while let Some((node, base_ptr)) = queue.pop_front() {
        let mut refs = Vec::new();
        collect_refs_in_value(node, &base_ptr, &mut refs);
        for found in refs {
            let Some(ref_str) = found.reference.as_deref() else {
                continue;
            };
            if !ref_str.starts_with('#') {
                continue;
            }
            let Ok(tokens) = parse_local_json_pointer(ref_str) else {
                continue;
            };
            let Some(target) = resolve_json_pointer_tokens(doc, &tokens) else {
                continue;
            };

            if let [c, s, schema, ..] = tokens.as_slice()
                && c == "components"
                && s == "schemas"
            {
                reachable_schemas.insert(schema.clone());
            }

            if visited_targets.insert(tokens.clone()) {
                let target_ptr = if tokens.is_empty() {
                    "#".to_owned()
                } else {
                    format!(
                        "#/{}",
                        tokens
                            .iter()
                            .map(|t| encode_json_pointer_token(t))
                            .collect::<Vec<_>>()
                            .join("/")
                    )
                };
                queue.push_back((target, target_ptr));
            }
        }
    }

    for (schema_name, _) in sorted_object_entries(schemas_map) {
        if !reachable_schemas.contains(schema_name) {
            issues.push(OpenApiAuditIssue::OrphanSchema {
                name: schema_name.to_owned(),
            });
        }
    }
}

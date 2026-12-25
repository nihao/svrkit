//! Pure, zero-I/O OpenAPI 3.1 JSON-AST audit kernel, security closure verifier, and
//! deterministic canonical JSON serializer.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};

use crate::model::{
    AnonymousAccessReason, OpenApiAuditError, OpenApiAuditIssue, OpenApiAuditPolicy,
    OpenApiHttpMethod, PublicOpenApiPath, SecurityAuditError, SecurityAuditIssue, SecurityScope,
    extract_path_template_params, validate_path_syntax,
};

const VALID_PARAMETER_LOCATIONS: [&str; 4] = ["path", "query", "header", "cookie"];
const VALID_API_KEY_LOCATIONS: [&str; 3] = ["query", "header", "cookie"];

// ---------- Public Audit Entrypoints ----------

/// Performs a full OpenAPI 3.1.x structural audit using the default [`OpenApiAuditPolicy`].
pub fn audit_openapi_31(doc: &Value) -> Result<(), OpenApiAuditError> {
    audit_openapi_31_with_policy(doc, &OpenApiAuditPolicy::default())
}

/// Performs a full OpenAPI 3.1.x structural audit governed by `policy`.
///
/// Validates:
/// - OpenAPI `3.1.<patch>` version and required `info`/`paths` objects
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

    check_version(root, &mut issues);
    check_info(root, &mut issues);
    check_components_structure(root, &mut issues);

    let mut operation_ids: BTreeMap<String, (String, OpenApiHttpMethod)> = BTreeMap::new();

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
                audit_webhooks(webhooks, &mut operation_ids, &mut issues);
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

/// Audits OpenAPI 3.1 security closure against an explicit `public_paths` allowlist.
///
/// Enforces full OpenAPI 3.1 security semantics:
/// - Top-level `security` inheritance and operation-level `security` override
/// - Explicit anonymous `security: []` and optional-auth `{}` OR branches
/// - Conjunction (AND) of multiple schemes inside a single Security Requirement Object and
///   disjunction (OR) across array elements
/// - Every referenced security scheme must have a valid OpenAPI 3.1 declaration in
///   `components.securitySchemes`
/// - Rejects non-array or malformed `security` definitions
/// - Rejects any operation allowing anonymous access that is absent from `public_paths`
/// - Rejects redundant `public_paths` entries (missing operations or protected operations)
pub fn audit_security_closure(
    doc: &Value,
    public_paths: &[PublicOpenApiPath],
) -> Result<(), SecurityAuditError> {
    let mut issues = Vec::new();

    let Some(root) = doc.as_object() else {
        issues.push(SecurityAuditIssue::RootNotObject);
        return Err(SecurityAuditError::new(issues));
    };

    let (valid_schemes, invalid_schemes) = collect_security_schemes(doc, root, &mut issues);

    let top_level_security = root.get("security").map(|val| {
        parse_and_validate_security_field(
            val,
            &SecurityScope::Document,
            &valid_schemes,
            &invalid_schemes,
            &mut issues,
        )
    });

    let paths = match root.get("paths") {
        Some(Value::Object(paths)) => paths,
        Some(_) => {
            issues.push(SecurityAuditIssue::MissingOrInvalidPaths {
                detail: "`paths` must be a JSON object".to_owned(),
            });
            return Err(SecurityAuditError::new(issues));
        }
        None => {
            issues.push(SecurityAuditIssue::MissingOrInvalidPaths {
                detail: "missing required object field `paths`".to_owned(),
            });
            return Err(SecurityAuditError::new(issues));
        }
    };

    let allowlist: BTreeSet<(OpenApiHttpMethod, &str)> = public_paths
        .iter()
        .map(|entry| (entry.method(), entry.path()))
        .collect();
    let mut seen_operations: BTreeSet<(OpenApiHttpMethod, String)> = BTreeSet::new();

    for (path, path_item_val) in sorted_object_entries(paths) {
        let Some(path_item) = path_item_val.as_object() else {
            issues.push(SecurityAuditIssue::PathItemNotObject {
                path: path.to_owned(),
            });
            continue;
        };

        for method in OpenApiHttpMethod::ALL {
            let Some(op_val) = path_item.get(method.as_oas_key()) else {
                continue;
            };
            seen_operations.insert((method, path.to_owned()));

            let Some(op_obj) = op_val.as_object() else {
                issues.push(SecurityAuditIssue::OperationNotObject {
                    path: path.to_owned(),
                    method,
                });
                continue;
            };

            let scope = SecurityScope::Operation {
                path: path.to_owned(),
                method,
            };

            let effective = match op_obj.get("security") {
                Some(op_sec_val) => Some(parse_and_validate_security_field(
                    op_sec_val,
                    &scope,
                    &valid_schemes,
                    &invalid_schemes,
                    &mut issues,
                )),
                None => top_level_security.as_ref().cloned(),
            };

            let is_allowlisted = allowlist.contains(&(method, path));

            match effective {
                None => {
                    if !is_allowlisted {
                        issues.push(SecurityAuditIssue::UnprotectedOperation {
                            path: path.to_owned(),
                            method,
                            reason: AnonymousAccessReason::NoSecurityConfigured,
                        });
                    }
                }
                Some(ParsedSecurity::Malformed) => {
                    // Already reported as MalformedSecurityField; fail-closed regardless of allowlist.
                }
                Some(ParsedSecurity::Valid(summary)) => {
                    if let Some(reason) = summary.anonymous_reason {
                        if !is_allowlisted {
                            issues.push(SecurityAuditIssue::UnprotectedOperation {
                                path: path.to_owned(),
                                method,
                                reason,
                            });
                        }
                    } else if is_allowlisted {
                        issues.push(SecurityAuditIssue::PublicPathIsProtected {
                            path: path.to_owned(),
                            method,
                        });
                    }
                }
            }
        }
    }

    // Check for redundant allowlist entries referencing operations absent from `paths`.
    let mut checked_missing: BTreeSet<(OpenApiHttpMethod, &str)> = BTreeSet::new();
    for entry in public_paths {
        let key = (entry.method(), entry.path());
        if !checked_missing.insert(key) {
            continue;
        }
        if !seen_operations.contains(&(entry.method(), entry.path().to_owned())) {
            issues.push(SecurityAuditIssue::PublicPathNotFound {
                path: entry.path().to_owned(),
                method: entry.method(),
            });
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(SecurityAuditError::new(issues))
    }
}

// ---------- Deterministic Canonical JSON ----------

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
                let mut entries: Vec<(&str, &Value)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_unstable_by_key(|(a, _)| *a);
                let mut ser_map = serializer.serialize_map(Some(entries.len()))?;
                for (key, val) in entries {
                    ser_map.serialize_entry(key, &Self(val))?;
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

fn parse_rfc6901_array_index(token: &str) -> Option<usize> {
    if token == "0" {
        return Some(0);
    }
    if token.is_empty() || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<usize>().ok()
}

// ---------- Internal Structural Audit Helpers ----------

fn sorted_object_entries(map: &Map<String, Value>) -> Vec<(&str, &Value)> {
    let mut entries: Vec<(&str, &Value)> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
    entries.sort_unstable_by_key(|(a, _)| *a);
    entries
}

fn is_valid_oas_31_version(version: &str) -> bool {
    let Some(rest) = version.strip_prefix("3.1.") else {
        return false;
    };
    let patch_part = rest.split(['-', '+']).next().unwrap_or("");
    !patch_part.is_empty() && patch_part.bytes().all(|b| b.is_ascii_digit())
}

fn check_version(root: &Map<String, Value>, issues: &mut Vec<OpenApiAuditIssue>) {
    match root.get("openapi") {
        Some(Value::String(version)) if is_valid_oas_31_version(version) => {}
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
    operation_ids: &mut BTreeMap<String, (String, OpenApiHttpMethod)>,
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

        if policy.require_kebab_case_paths && !policy.kebab_case_exempt_paths.contains(path) {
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

        let Some(path_item) = path_item_val.as_object() else {
            issues.push(OpenApiAuditIssue::PathItemNotObject {
                path: path.to_owned(),
            });
            continue;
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

        for method in OpenApiHttpMethod::ALL {
            let Some(op_val) = path_item.get(method.as_oas_key()) else {
                continue;
            };
            let Some(op_obj) = op_val.as_object() else {
                issues.push(OpenApiAuditIssue::OperationNotObject {
                    path: path.to_owned(),
                    method,
                });
                continue;
            };

            check_operation_id(op_obj, path, method, operation_ids, issues);

            let op_params = parse_parameter_list(
                doc,
                op_obj.get("parameters"),
                path,
                Some(method),
                &template_set,
                issues,
            );

            // Effective parameters: inherit path-level, override by `(name, location)` from operation.
            let mut effective = path_level_params.clone();
            for (key, param) in op_params {
                effective.insert(key, param);
            }

            for template_param in &template_params {
                if !effective.contains_key(&(template_param.clone(), "path".to_owned())) {
                    issues.push(OpenApiAuditIssue::MissingPathParameter {
                        path: path.to_owned(),
                        method,
                        parameter: template_param.clone(),
                    });
                }
            }
        }
    }
}

fn audit_webhooks(
    webhooks: &Map<String, Value>,
    operation_ids: &mut BTreeMap<String, (String, OpenApiHttpMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    for (name, item_val) in sorted_object_entries(webhooks) {
        let Some(item_obj) = item_val.as_object() else {
            issues.push(OpenApiAuditIssue::PathItemNotObject {
                path: format!("webhooks.{name}"),
            });
            continue;
        };
        for method in OpenApiHttpMethod::ALL {
            let Some(op_val) = item_obj.get(method.as_oas_key()) else {
                continue;
            };
            let Some(op_obj) = op_val.as_object() else {
                issues.push(OpenApiAuditIssue::OperationNotObject {
                    path: format!("webhooks.{name}"),
                    method,
                });
                continue;
            };
            check_operation_id(
                op_obj,
                &format!("webhooks.{name}"),
                method,
                operation_ids,
                issues,
            );
        }
    }
}

fn check_operation_id(
    op_obj: &Map<String, Value>,
    path: &str,
    method: OpenApiHttpMethod,
    operation_ids: &mut BTreeMap<String, (String, OpenApiHttpMethod)>,
    issues: &mut Vec<OpenApiAuditIssue>,
) {
    match op_obj.get("operationId").and_then(Value::as_str) {
        Some(op_id) if !op_id.trim().is_empty() => {
            if let Some((first_path, first_method)) = operation_ids.get(op_id) {
                issues.push(OpenApiAuditIssue::DuplicateOperationId {
                    operation_id: op_id.to_owned(),
                    first_path: first_path.clone(),
                    first_method: *first_method,
                    duplicate_path: path.to_owned(),
                    duplicate_method: method,
                });
            } else {
                operation_ids.insert(op_id.to_owned(), (path.to_owned(), method));
            }
        }
        _ => issues.push(OpenApiAuditIssue::MissingOrEmptyOperationId {
            path: path.to_owned(),
            method,
        }),
    }
}

#[derive(Debug, Clone)]
struct ParsedParam {
    _required: bool,
}

fn resolve_local_ref_chain<'a>(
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

fn parse_parameter_list(
    doc: &Value,
    raw_params: Option<&Value>,
    path: &str,
    method: Option<OpenApiHttpMethod>,
    template_params: &BTreeSet<&str>,
    issues: &mut Vec<OpenApiAuditIssue>,
) -> BTreeMap<(String, String), ParsedParam> {
    let mut parsed = BTreeMap::new();
    let Some(params_val) = raw_params else {
        return parsed;
    };
    let Some(items) = params_val.as_array() else {
        issues.push(OpenApiAuditIssue::InvalidParametersField {
            path: path.to_owned(),
            method,
            reason: "`parameters` must be a JSON array".to_owned(),
        });
        return parsed;
    };

    for (idx, item) in items.iter().enumerate() {
        let resolved = match resolve_local_ref_chain(doc, item) {
            Ok(v) => v,
            Err(reason) => {
                issues.push(OpenApiAuditIssue::InvalidParametersField {
                    path: path.to_owned(),
                    method,
                    reason: format!("parameter[{idx}]: {reason}"),
                });
                continue;
            }
        };

        let Some(obj) = resolved.as_object() else {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method,
                reason: format!("parameter[{idx}] must be a JSON object"),
            });
            continue;
        };

        let Some(name) = obj
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method,
                reason: format!("parameter[{idx}] requires a non-empty string `name`"),
            });
            continue;
        };

        let Some(location) = obj.get("in").and_then(Value::as_str) else {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method,
                reason: format!("parameter `{name}` requires a string `in` field"),
            });
            continue;
        };

        if !VALID_PARAMETER_LOCATIONS.contains(&location) {
            issues.push(OpenApiAuditIssue::InvalidParametersField {
                path: path.to_owned(),
                method,
                reason: format!(
                    "parameter `{name}` has unsupported `in` value `{location}` (expected path|query|header|cookie)"
                ),
            });
            continue;
        }

        let key = (name.to_owned(), location.to_owned());
        if parsed.contains_key(&key) {
            issues.push(OpenApiAuditIssue::DuplicateParameter {
                path: path.to_owned(),
                method,
                name: name.to_owned(),
                location: location.to_owned(),
            });
            continue;
        }

        let required = match obj.get("required") {
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                issues.push(OpenApiAuditIssue::InvalidPathParameter {
                    path: path.to_owned(),
                    method,
                    name: name.to_owned(),
                    reason: "`required` must be a boolean".to_owned(),
                });
                false
            }
            None => false,
        };

        if location == "path" {
            if !required {
                issues.push(OpenApiAuditIssue::InvalidPathParameter {
                    path: path.to_owned(),
                    method,
                    name: name.to_owned(),
                    reason: "path parameter must explicitly set `required: true`".to_owned(),
                });
            }
            if !template_params.contains(name) {
                issues.push(OpenApiAuditIssue::ExtraPathParameter {
                    path: path.to_owned(),
                    method,
                    parameter: name.to_owned(),
                });
            }
        }

        parsed.insert(
            key,
            ParsedParam {
                _required: required,
            },
        );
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
        } else if !policy.allow_external_refs {
            issues.push(OpenApiAuditIssue::InvalidRef {
                pointer: found.pointer.clone(),
                reference: ref_str.to_owned(),
                reason: "non-local `$ref` is disallowed by policy (expected local `#/...` pointer)"
                    .to_owned(),
            });
        }
    }

    if !policy.check_orphan_schemas {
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

            if tokens.len() >= 3 && tokens[0] == "components" && tokens[1] == "schemas" {
                reachable_schemas.insert(tokens[2].clone());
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

// ---------- Internal Security Closure Helpers ----------

fn collect_security_schemes(
    doc: &Value,
    root: &Map<String, Value>,
    issues: &mut Vec<SecurityAuditIssue>,
) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let mut valid = BTreeSet::new();
    let mut invalid = BTreeMap::new();

    let Some(components_val) = root.get("components") else {
        return (valid, invalid);
    };
    let Some(components) = components_val.as_object() else {
        issues.push(SecurityAuditIssue::InvalidComponents {
            detail: "`components` must be a JSON object".to_owned(),
        });
        return (valid, invalid);
    };
    let Some(schemes_val) = components.get("securitySchemes") else {
        return (valid, invalid);
    };
    let Some(schemes) = schemes_val.as_object() else {
        issues.push(SecurityAuditIssue::InvalidComponents {
            detail: "`components.securitySchemes` must be a JSON object".to_owned(),
        });
        return (valid, invalid);
    };

    for (name, scheme_val) in sorted_object_entries(schemes) {
        match validate_security_scheme_object(doc, scheme_val) {
            Ok(()) => {
                valid.insert(name.to_owned());
            }
            Err(reason) => {
                issues.push(SecurityAuditIssue::InvalidSecurityScheme {
                    name: name.to_owned(),
                    reason: reason.clone(),
                });
                invalid.insert(name.to_owned(), reason);
            }
        }
    }

    (valid, invalid)
}

fn validate_security_scheme_object(doc: &Value, scheme_val: &Value) -> Result<(), String> {
    let resolved = resolve_local_ref_chain(doc, scheme_val).map_err(ToOwned::to_owned)?;
    let Some(obj) = resolved.as_object() else {
        return Err("security scheme must be a JSON object".to_owned());
    };
    let Some(scheme_type) = obj.get("type").and_then(Value::as_str) else {
        return Err("missing required string field `type`".to_owned());
    };

    match scheme_type {
        "apiKey" => {
            match obj.get("name").and_then(Value::as_str) {
                Some(n) if !n.trim().is_empty() => {}
                _ => return Err("`apiKey` scheme requires a non-empty string `name`".to_owned()),
            }
            match obj.get("in").and_then(Value::as_str) {
                Some(loc) if VALID_API_KEY_LOCATIONS.contains(&loc) => Ok(()),
                Some(loc) => Err(format!(
                    "`apiKey` scheme has invalid `in` value `{loc}` (expected query|header|cookie)"
                )),
                None => Err("`apiKey` scheme requires string field `in`".to_owned()),
            }
        }
        "http" => match obj.get("scheme").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() => Ok(()),
            _ => Err("`http` scheme requires a non-empty string `scheme`".to_owned()),
        },
        "mutualTLS" => Ok(()),
        "openIdConnect" => match obj.get("openIdConnectUrl").and_then(Value::as_str) {
            Some(url) if !url.trim().is_empty() => Ok(()),
            _ => Err(
                "`openIdConnect` scheme requires a non-empty string `openIdConnectUrl`".to_owned(),
            ),
        },
        "oauth2" => {
            let Some(flows) = obj.get("flows").and_then(Value::as_object) else {
                return Err("`oauth2` scheme requires an object `flows` field".to_owned());
            };
            validate_oauth2_flows(flows)
        }
        other => Err(format!(
            "unsupported security scheme `type` `{other}` (expected apiKey|http|mutualTLS|oauth2|openIdConnect)"
        )),
    }
}

fn validate_oauth2_flows(flows: &Map<String, Value>) -> Result<(), String> {
    let mut found_flow = false;
    for (flow_name, flow_val) in sorted_object_entries(flows) {
        if flow_name.starts_with("x-") {
            continue;
        }
        let Some(flow_obj) = flow_val.as_object() else {
            return Err(format!("oauth2 flow `{flow_name}` must be a JSON object"));
        };
        let (require_auth_url, require_token_url) = match flow_name {
            "implicit" => (true, false),
            "password" | "clientCredentials" => (false, true),
            "authorizationCode" => (true, true),
            other => return Err(format!("unsupported oauth2 flow `{other}`")),
        };
        found_flow = true;

        if require_auth_url
            && !flow_obj
                .get("authorizationUrl")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(format!(
                "oauth2 flow `{flow_name}` requires non-empty `authorizationUrl`"
            ));
        }
        if require_token_url
            && !flow_obj
                .get("tokenUrl")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(format!(
                "oauth2 flow `{flow_name}` requires non-empty `tokenUrl`"
            ));
        }
        if !flow_obj.get("scopes").is_some_and(Value::is_object) {
            return Err(format!(
                "oauth2 flow `{flow_name}` requires object field `scopes`"
            ));
        }
    }

    if !found_flow {
        return Err("`oauth2` scheme `flows` must declare at least one flow".to_owned());
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum ParsedSecurity {
    Malformed,
    Valid(SecuritySummary),
}

#[derive(Debug, Clone)]
struct SecuritySummary {
    anonymous_reason: Option<AnonymousAccessReason>,
}

fn parse_and_validate_security_field(
    value: &Value,
    scope: &SecurityScope,
    valid_schemes: &BTreeSet<String>,
    invalid_schemes: &BTreeMap<String, String>,
    issues: &mut Vec<SecurityAuditIssue>,
) -> ParsedSecurity {
    let Some(items) = value.as_array() else {
        issues.push(SecurityAuditIssue::MalformedSecurityField {
            scope: scope.clone(),
            reason: "`security` must be a JSON array".to_owned(),
        });
        return ParsedSecurity::Malformed;
    };

    if items.is_empty() {
        return ParsedSecurity::Valid(SecuritySummary {
            anonymous_reason: Some(AnonymousAccessReason::ExplicitEmptySecurity),
        });
    }

    let mut malformed = false;
    let mut has_anonymous_branch = false;

    for (idx, req_val) in items.iter().enumerate() {
        let Some(req_obj) = req_val.as_object() else {
            issues.push(SecurityAuditIssue::MalformedSecurityField {
                scope: scope.clone(),
                reason: format!(
                    "`security[{idx}]` must be a JSON object mapping scheme names to scope arrays"
                ),
            });
            malformed = true;
            continue;
        };

        if req_obj.is_empty() {
            has_anonymous_branch = true;
            continue;
        }

        // Every key inside this requirement object is combined with logical AND.
        for (scheme_name, scopes_val) in sorted_object_entries(req_obj) {
            if scheme_name.trim().is_empty() {
                issues.push(SecurityAuditIssue::MalformedSecurityField {
                    scope: scope.clone(),
                    reason: format!("`security[{idx}]` contains an empty security scheme name"),
                });
                malformed = true;
                continue;
            }

            let Some(scopes_arr) = scopes_val.as_array() else {
                issues.push(SecurityAuditIssue::MalformedSecurityField {
                    scope: scope.clone(),
                    reason: format!(
                        "`security[{idx}].{scheme_name}` scopes must be a JSON array of strings"
                    ),
                });
                malformed = true;
                continue;
            };

            if scopes_arr.iter().any(|item| !item.is_string()) {
                issues.push(SecurityAuditIssue::MalformedSecurityField {
                    scope: scope.clone(),
                    reason: format!(
                        "`security[{idx}].{scheme_name}` scopes array must contain only strings"
                    ),
                });
                malformed = true;
                continue;
            }

            if !valid_schemes.contains(scheme_name) {
                if let Some(reason) = invalid_schemes.get(scheme_name) {
                    issues.push(SecurityAuditIssue::InvalidReferencedSecurityScheme {
                        scope: scope.clone(),
                        scheme: scheme_name.to_owned(),
                        reason: reason.clone(),
                    });
                } else {
                    issues.push(SecurityAuditIssue::UndeclaredSecurityScheme {
                        scope: scope.clone(),
                        scheme: scheme_name.to_owned(),
                    });
                }
            }
        }
    }

    if malformed {
        ParsedSecurity::Malformed
    } else {
        ParsedSecurity::Valid(SecuritySummary {
            anonymous_reason: has_anonymous_branch
                .then_some(AnonymousAccessReason::OptionalAnonymousBranch),
        })
    }
}

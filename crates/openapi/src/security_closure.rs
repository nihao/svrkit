//! Pure OpenAPI 3.1 / 3.2 security closure verifier (`SK-AR-02`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::model::{
    AnonymousAccessReason, OpenApiHttpMethod, PublicOpenApiPath, SecurityAuditError,
    SecurityAuditIssue, SecurityScope,
};

use crate::json_pointer::{
    PathItemOperationEntry, PathItemResolveError, collect_path_item_operations,
    resolve_local_ref_chain, resolve_path_item_object, sorted_object_entries,
};

const VALID_API_KEY_LOCATIONS: [&str; 3] = ["query", "header", "cookie"];

/// Audits OpenAPI 3.1 / 3.2 security closure against an explicit `public_paths` allowlist.
///
/// Enforces full OpenAPI security semantics without bypasses:
/// - Resolves Path Item `$ref` chains against `#/components/pathItems/...` (with cycle detection
///   and sibling merging), failing closed on cyclic, dangling, external, or non-object targets
/// - Audits all fixed OpenAPI 3.1 / 3.2 HTTP methods (including `"query"`) as well as OpenAPI 3.2
///   `"additionalOperations"` maps
/// - Top-level `security` inheritance and operation-level `security` override
/// - Explicit anonymous `security: []` and optional-auth `{}` OR branches
/// - Conjunction (AND) of multiple schemes inside a single Security Requirement Object and
///   disjunction (OR) across array elements
/// - Every referenced security scheme must have a valid OpenAPI declaration in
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

    let mut standard_allowlist: BTreeSet<(OpenApiHttpMethod, &str)> = BTreeSet::new();
    let mut additional_allowlist: BTreeSet<(&str, &str)> = BTreeSet::new();
    for entry in public_paths {
        if let Some(m) = entry.method() {
            standard_allowlist.insert((m, entry.path()));
        } else if let Some(custom) = entry.additional_method() {
            additional_allowlist.insert((custom, entry.path()));
        }
    }

    let mut seen_standard: BTreeSet<(OpenApiHttpMethod, String)> = BTreeSet::new();
    let mut seen_additional: BTreeSet<(String, String)> = BTreeSet::new();

    for (path, path_item_val) in sorted_object_entries(paths) {
        let path_item = match resolve_path_item_object(doc, path_item_val) {
            Ok(map) => map,
            Err(PathItemResolveError::NotObject) => {
                issues.push(SecurityAuditIssue::PathItemNotObject {
                    path: path.to_owned(),
                });
                continue;
            }
            Err(PathItemResolveError::InvalidRef(reason)) => {
                issues.push(SecurityAuditIssue::InvalidPathItemRef {
                    path: path.to_owned(),
                    reason: reason.to_owned(),
                });
                continue;
            }
        };

        for entry in collect_path_item_operations(&path_item) {
            match entry {
                PathItemOperationEntry::Standard {
                    method,
                    value: op_val,
                } => {
                    seen_standard.insert((method, path.to_owned()));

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

                    let is_allowlisted = standard_allowlist.contains(&(method, path));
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
                PathItemOperationEntry::InvalidAdditionalOperations { reason } => {
                    issues.push(SecurityAuditIssue::InvalidAdditionalOperations {
                        path: path.to_owned(),
                        reason,
                    });
                }
                PathItemOperationEntry::Additional {
                    method: custom_method,
                    value: op_val,
                } => {
                    seen_additional.insert((custom_method.to_owned(), path.to_owned()));

                    let Some(op_obj) = op_val.as_object() else {
                        issues.push(SecurityAuditIssue::AdditionalOperationNotObject {
                            path: path.to_owned(),
                            method: custom_method.to_owned(),
                        });
                        continue;
                    };

                    let scope = SecurityScope::AdditionalOperation {
                        path: path.to_owned(),
                        method: custom_method.to_owned(),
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

                    let is_allowlisted = additional_allowlist.contains(&(custom_method, path));
                    match effective {
                        None => {
                            if !is_allowlisted {
                                issues.push(SecurityAuditIssue::UnprotectedAdditionalOperation {
                                    path: path.to_owned(),
                                    method: custom_method.to_owned(),
                                    reason: AnonymousAccessReason::NoSecurityConfigured,
                                });
                            }
                        }
                        Some(ParsedSecurity::Malformed) => {}
                        Some(ParsedSecurity::Valid(summary)) => {
                            if let Some(reason) = summary.anonymous_reason {
                                if !is_allowlisted {
                                    issues.push(
                                        SecurityAuditIssue::UnprotectedAdditionalOperation {
                                            path: path.to_owned(),
                                            method: custom_method.to_owned(),
                                            reason,
                                        },
                                    );
                                }
                            } else if is_allowlisted {
                                issues.push(SecurityAuditIssue::PublicAdditionalPathIsProtected {
                                    path: path.to_owned(),
                                    method: custom_method.to_owned(),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // Check for redundant allowlist entries referencing operations absent from `paths`.
    let mut checked_missing_std: BTreeSet<(OpenApiHttpMethod, &str)> = BTreeSet::new();
    let mut checked_missing_add: BTreeSet<(&str, &str)> = BTreeSet::new();
    for entry in public_paths {
        if let Some(method) = entry.method() {
            if !checked_missing_std.insert((method, entry.path())) {
                continue;
            }
            if !seen_standard.contains(&(method, entry.path().to_owned())) {
                issues.push(SecurityAuditIssue::PublicPathNotFound {
                    path: entry.path().to_owned(),
                    method,
                });
            }
        } else if let Some(custom_method) = entry.additional_method() {
            if !checked_missing_add.insert((custom_method, entry.path())) {
                continue;
            }
            if !seen_additional.contains(&(custom_method.to_owned(), entry.path().to_owned())) {
                issues.push(SecurityAuditIssue::PublicAdditionalPathNotFound {
                    path: entry.path().to_owned(),
                    method: custom_method.to_owned(),
                });
            }
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(SecurityAuditError::new(issues))
    }
}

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

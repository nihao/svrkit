#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
#[cfg(feature = "fs")]
use std::env;
#[cfg(feature = "fs")]
use std::fs;
#[cfg(feature = "fs")]
use std::path::PathBuf;
#[cfg(feature = "fs")]
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value, json};
use svrkit_core::{canonical_json_sha256, to_canonical_json, to_canonical_json_pretty};
use svrkit_openapi::{
    AnonymousAccessReason, OpenApiAuditIssue, OpenApiAuditPolicy, OpenApiHttpMethod,
    PublicOpenApiPath, PublicPathError, SecurityAuditIssue, SecurityScope, audit_openapi_31,
    audit_openapi_31_with_policy, audit_security_closure, decode_json_pointer_token,
    encode_json_pointer_token,
};
#[cfg(feature = "fs")]
use svrkit_openapi::{
    OpenApiExportError, OpenApiExportMode, OpenApiSnapshotOutcome, verify_or_export_openapi,
};

fn minimal_valid_doc() -> Value {
    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "Sample API",
            "version": "1.0.0"
        },
        "security": [
            { "bearerAuth": [] }
        ],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer"
                }
            },
            "schemas": {
                "Item": {
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" }
                    }
                }
            }
        },
        "paths": {
            "/health": {
                "get": {
                    "operationId": "getHealth",
                    "security": [],
                    "responses": {
                        "200": { "description": "ok" }
                    }
                }
            },
            "/items/{item_id}": {
                "parameters": [
                    {
                        "name": "item_id",
                        "in": "path",
                        "required": true,
                        "schema": { "type": "string" }
                    }
                ],
                "get": {
                    "operationId": "getItem",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/Item" }
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

#[cfg(feature = "fs")]
fn temp_test_dir(prefix: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!(
        "svrkit-openapi-{prefix}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

// ---------- OAS 3.1.x & Basic Structure ----------

#[test]
fn valid_document_passes_structural_and_security_audits() {
    let doc = minimal_valid_doc();
    assert!(audit_openapi_31(&doc).is_ok());
    let public = [PublicOpenApiPath::try_new("GET", "/health").expect("valid public path")];
    assert!(audit_security_closure(&doc, &public).is_ok());
}

#[test]
fn version_validation_accepts_3_1_x_and_rejects_other_versions() {
    for good in ["3.1.0", "3.1.1", "3.1.12", "3.1.0-rc1"] {
        let mut doc = minimal_valid_doc();
        doc["openapi"] = json!(good);
        assert!(
            audit_openapi_31(&doc).is_ok(),
            "expected version `{good}` to pass"
        );
    }

    for bad in [
        json!("3.0.3"),
        json!("3.2.0"),
        json!("3.1."),
        json!("3.1.x"),
        json!(""),
        json!(3.1),
    ] {
        let mut doc = minimal_valid_doc();
        doc["openapi"] = bad.clone();
        let err = audit_openapi_31(&doc).expect_err("invalid openapi version must fail");
        assert!(
            err.issues()
                .iter()
                .any(|i| matches!(i, OpenApiAuditIssue::MissingOrInvalidVersion { .. })),
            "expected MissingOrInvalidVersion for `{bad}`, got {err}"
        );
    }
}

#[test]
fn basic_required_fields_are_validated() {
    let err = audit_openapi_31(&json!([])).expect_err("non-object root must fail");
    assert_eq!(err.issues(), &[OpenApiAuditIssue::RootNotObject]);

    let missing_all = json!({});
    let err = audit_openapi_31(&missing_all).expect_err("empty object must fail");
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::MissingOrInvalidVersion { found: None }
    )));
    assert!(
        err.issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::MissingOrInvalidInfo { .. }))
    );
    assert!(
        err.issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::MissingOrInvalidPaths { .. }))
    );

    let blank_info = json!({
        "openapi": "3.1.0",
        "info": { "title": "   ", "version": "" },
        "paths": {},
        "components": "bad",
        "webhooks": []
    });
    let err =
        audit_openapi_31(&blank_info).expect_err("invalid info/components/webhooks must fail");
    assert!(
        err.issues()
            .iter()
            .filter(|i| matches!(i, OpenApiAuditIssue::MissingOrInvalidInfo { .. }))
            .count()
            == 2
    );
    assert!(
        err.issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::InvalidComponents { .. }))
    );
    assert!(
        err.issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::InvalidWebhooks { .. }))
    );
}

// ---------- Local `$ref` Resolution, Cycles, RFC 6901 Escapes, Orphans ----------

#[test]
fn local_refs_support_nested_recursive_cycles_and_rfc6901_escaped_tokens() {
    assert_eq!(
        decode_json_pointer_token("Foo~1Bar~0Baz~01Qux").expect("valid"),
        "Foo/Bar~Baz~1Qux"
    );
    assert_eq!(
        encode_json_pointer_token("Foo/Bar~Baz~1Qux"),
        "Foo~1Bar~0Baz~01Qux"
    );
    assert_eq!(
        decode_json_pointer_token("bad~2escape"),
        Err(svrkit_openapi::JsonPointerError::InvalidEscapeSequence)
    );
    assert_eq!(
        decode_json_pointer_token("dangling~"),
        Err(svrkit_openapi::JsonPointerError::DanglingEscape)
    );

    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Graph API", "version": "1.0.0" },
        "components": {
            "parameters": {
                "NodeId": {
                    "name": "node_id",
                    "in": "path",
                    "required": true,
                    "schema": { "$ref": "#/components/schemas/Id~1Token" }
                }
            },
            "schemas": {
                "Id/Token": { "type": "string" },
                "A~B": {
                    "type": "object",
                    "properties": {
                        "selfRef": { "$ref": "#/components/schemas/A~0B" },
                        "tildeOne": { "$ref": "#/components/schemas/A~01B" },
                        "$ref": { "type": "string" }
                    },
                    "example": { "$ref": "not-a-real-pointer" }
                },
                "A~1B": {
                    "type": "object",
                    "properties": {
                        "back": { "$ref": "#/components/schemas/A~0B" }
                    }
                }
            }
        },
        "paths": {
            "/nodes/{node_id}": {
                "parameters": [
                    { "$ref": "#/components/parameters/NodeId" }
                ],
                "get": {
                    "operationId": "getNode",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/A~0B" }
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    audit_openapi_31(&doc).expect("nested, cyclic, and escaped local refs must resolve cleanly");
}

#[test]
fn dangling_invalid_external_and_orphan_schemas_are_detected() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Broken Refs", "version": "1.0.0" },
        "components": {
            "schemas": {
                "Reachable": {
                    "type": "object",
                    "properties": {
                        "missing": { "$ref": "#/components/schemas/DoesNotExist" },
                        "badEscape": { "$ref": "#/components/schemas/Bad~2Escape" },
                        "external": { "$ref": "https://example.com/schema.json" },
                        "nonString": { "$ref": 42 }
                    }
                },
                "OrphanA": {
                    "type": "object",
                    "properties": {
                        "b": { "$ref": "#/components/schemas/OrphanB" }
                    }
                },
                "OrphanB": {
                    "type": "object",
                    "properties": {
                        "a": { "$ref": "#/components/schemas/OrphanA" }
                    }
                }
            }
        },
        "paths": {
            "/items": {
                "get": {
                    "operationId": "listItems",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": { "$ref": "#/components/schemas/Reachable" }
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    let err = audit_openapi_31(&doc).expect_err("broken refs and orphan cycle must fail");
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::DanglingRef { reference, .. } if reference == "#/components/schemas/DoesNotExist"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidRef { reference, .. } if reference == "#/components/schemas/Bad~2Escape"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidRef { reference, .. } if reference == "https://example.com/schema.json"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidRef { reference, .. } if reference == "<non-string>"
    )));
    assert!(err.issues().contains(&OpenApiAuditIssue::OrphanSchema {
        name: "OrphanA".to_owned()
    }));
    assert!(err.issues().contains(&OpenApiAuditIssue::OrphanSchema {
        name: "OrphanB".to_owned()
    }));

    // Disabling orphan checks suppresses OrphanSchema while preserving ref validation.
    let relaxed = OpenApiAuditPolicy::default()
        .with_orphan_schema_check(false)
        .with_allow_external_refs(true);
    let err2 = audit_openapi_31_with_policy(&doc, &relaxed).expect_err("dangling ref still fails");
    assert!(
        !err2
            .issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::OrphanSchema { .. }))
    );
    assert!(
        !err2.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::InvalidRef { reference, .. } if reference == "https://example.com/schema.json"
        ))
    );
}

// ---------- Optional Kebab-Case Paths ----------

#[test]
fn optional_kebab_case_policy_enforces_static_segments_and_supports_exemptions() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Paths API", "version": "1.0.0" },
        "paths": {
            "/v1/user-profiles/{userId}": {
                "parameters": [
                    { "name": "userId", "in": "path", "required": true }
                ],
                "get": { "operationId": "getUserProfile", "responses": { "200": { "description": "ok" } } }
            },
            "/v1/user_orders": {
                "get": { "operationId": "listUserOrders", "responses": { "200": { "description": "ok" } } }
            },
            "/v1/camelCase": {
                "get": { "operationId": "camelOp", "responses": { "200": { "description": "ok" } } }
            },
            "/.well-known/oauth-protected-resource": {
                "get": { "operationId": "oauthMeta", "responses": { "200": { "description": "ok" } } }
            }
        }
    });

    // Disabled by default: passes.
    assert!(audit_openapi_31(&doc).is_ok());

    // Strict kebab-case with exemption for `/.well-known/...`.
    let policy = OpenApiAuditPolicy::strict()
        .with_kebab_case_exempt_path("/.well-known/oauth-protected-resource");
    let err =
        audit_openapi_31_with_policy(&doc, &policy).expect_err("non-kebab segments must fail");
    assert_eq!(
        err.issues(),
        &[
            OpenApiAuditIssue::NonKebabCasePathSegment {
                path: "/v1/camelCase".to_owned(),
                segment: "camelCase".to_owned(),
            },
            OpenApiAuditIssue::NonKebabCasePathSegment {
                path: "/v1/user_orders".to_owned(),
                segment: "user_orders".to_owned(),
            },
        ]
    );
}

// ---------- Path Parameters Inheritance, Override, and Bidirectional Consistency ----------

#[test]
fn path_parameters_inheritance_override_required_and_bidirectional_consistency() {
    let valid_inheritance_and_override = json!({
        "openapi": "3.1.0",
        "info": { "title": "Params API", "version": "1.0.0" },
        "paths": {
            "/orgs/{org_id}/items/{item_id}": {
                "parameters": [
                    { "name": "org_id", "in": "path", "required": true },
                    { "name": "item_id", "in": "query", "required": false }
                ],
                "get": {
                    "operationId": "getOrgItem",
                    "parameters": [
                        { "name": "org_id", "in": "path", "required": true, "description": "overridden" },
                        { "name": "item_id", "in": "path", "required": true }
                    ],
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });
    audit_openapi_31(&valid_inheritance_and_override)
        .expect("path inheritance, override, and distinct (name, in) must pass");

    let invalid_params = json!({
        "openapi": "3.1.0",
        "info": { "title": "Bad Params", "version": "1.0.0" },
        "paths": {
            "/orgs/{org_id}/items/{item_id}": {
                "parameters": [
                    { "name": "org_id", "in": "path", "required": true },
                    { "name": "ghost_path", "in": "path", "required": true }
                ],
                "get": {
                    "operationId": "getBad",
                    "parameters": [
                        { "name": "org_id", "in": "path", "required": false },
                        { "name": "extra_op", "in": "path", "required": true }
                    ],
                    "responses": { "200": { "description": "ok" } }
                },
                "delete": {
                    "operationId": "deleteBad",
                    "parameters": [
                        { "name": "item_id", "in": "path", "required": true },
                        { "name": "item_id", "in": "path", "required": true }
                    ],
                    "responses": { "204": { "description": "deleted" } }
                }
            }
        }
    });

    let err = audit_openapi_31(&invalid_params).expect_err("parameter violations must fail");
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::ExtraPathParameter {
                path: "/orgs/{org_id}/items/{item_id}".to_owned(),
                method: None,
                parameter: "ghost_path".to_owned(),
            })
    );
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidPathParameter {
            method: Some(OpenApiHttpMethod::Get),
            name,
            ..
        } if name == "org_id"
    )));
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::ExtraPathParameter {
                path: "/orgs/{org_id}/items/{item_id}".to_owned(),
                method: Some(OpenApiHttpMethod::Get),
                parameter: "extra_op".to_owned(),
            })
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::MissingPathParameter {
                path: "/orgs/{org_id}/items/{item_id}".to_owned(),
                method: OpenApiHttpMethod::Get,
                parameter: "item_id".to_owned(),
            })
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::DuplicateParameter {
                path: "/orgs/{org_id}/items/{item_id}".to_owned(),
                method: Some(OpenApiHttpMethod::Delete),
                name: "item_id".to_owned(),
                location: "path".to_owned(),
            })
    );
}

// ---------- OperationId Global Uniqueness & Non-Empty ----------

#[test]
fn operation_id_must_be_non_empty_and_globally_unique() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "OpId API", "version": "1.0.0" },
        "paths": {
            "/a": {
                "get": { "operationId": "dupOp", "responses": { "200": { "description": "ok" } } },
                "post": { "operationId": "   ", "responses": { "200": { "description": "ok" } } }
            },
            "/b": {
                "delete": { "operationId": "dupOp", "responses": { "200": { "description": "ok" } } },
                "put": { "responses": { "200": { "description": "ok" } } }
            }
        }
    });

    let err = audit_openapi_31(&doc).expect_err("duplicate and empty operationIds must fail");
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::MissingOrEmptyOperationId {
                path: "/a".to_owned(),
                method: OpenApiHttpMethod::Post,
            })
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::MissingOrEmptyOperationId {
                path: "/b".to_owned(),
                method: OpenApiHttpMethod::Put,
            })
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::DuplicateOperationId {
                operation_id: "dupOp".to_owned(),
                first_path: "/a".to_owned(),
                first_method: OpenApiHttpMethod::Get,
                duplicate_path: "/b".to_owned(),
                duplicate_method: OpenApiHttpMethod::Delete,
            })
    );
}

// ---------- PublicOpenApiPath & Security Closure ----------

#[test]
fn public_openapi_path_parses_all_methods_and_rejects_malformed_inputs() {
    for raw in [
        "get", "GET", "Put", "POST", "delete", "options", "head", "patch", "trace",
    ] {
        let p =
            PublicOpenApiPath::try_new(raw, "/health/{check_id}").expect("valid method and path");
        assert_eq!(p.path(), "/health/{check_id}");
    }

    assert!(matches!(
        PublicOpenApiPath::try_new("BREW", "/coffee"),
        Err(PublicPathError::InvalidMethod { .. })
    ));
    assert!(matches!(
        PublicOpenApiPath::try_new(" GET ", "/health"),
        Err(PublicPathError::InvalidMethod { .. })
    ));
    assert!(matches!(
        PublicOpenApiPath::try_new("GET", "no-leading-slash"),
        Err(PublicPathError::InvalidPath { .. })
    ));
    assert!(matches!(
        PublicOpenApiPath::try_new("GET", "/bad//segment"),
        Err(PublicPathError::InvalidPath { .. })
    ));
    assert!(matches!(
        PublicOpenApiPath::try_new("GET", "/bad?query=1"),
        Err(PublicPathError::InvalidPath { .. })
    ));
    assert!(matches!(
        PublicOpenApiPath::try_new("GET", "/unclosed/{id"),
        Err(PublicPathError::InvalidPath { .. })
    ));
}

#[test]
fn security_closure_handles_inheritance_override_anonymous_or_and_combinations() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Sec API", "version": "1.0.0" },
        "security": [
            { "bearerAuth": [] }
        ],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" },
                "apiKeyAuth": { "type": "apiKey", "name": "X-Api-Key", "in": "header" },
                "mtlsAuth": { "type": "mutualTLS" },
                "oidcAuth": { "type": "openIdConnect", "openIdConnectUrl": "https://auth.example.com/.well-known/openid-configuration" },
                "oauthAuth": {
                    "type": "oauth2",
                    "flows": {
                        "clientCredentials": {
                            "tokenUrl": "https://auth.example.com/token",
                            "scopes": { "items:read": "Read items" }
                        }
                    }
                }
            }
        },
        "paths": {
            "/items": {
                // Inherits top-level bearerAuth
                "get": { "operationId": "listItems", "responses": { "200": { "description": "ok" } } },
                // AND combination: both bearerAuth AND apiKeyAuth required
                "post": {
                    "operationId": "createItem",
                    "security": [{ "bearerAuth": [], "apiKeyAuth": [] }],
                    "responses": { "201": { "description": "created" } }
                },
                // OR combination (both branches require auth, no empty `{}`)
                "put": {
                    "operationId": "replaceItem",
                    "security": [{ "mtlsAuth": [] }, { "oauthAuth": ["items:read"] }],
                    "responses": { "200": { "description": "ok" } }
                },
                // Single override with OIDC
                "patch": {
                    "operationId": "patchItem",
                    "security": [{ "oidcAuth": [] }],
                    "responses": { "200": { "description": "ok" } }
                },
                // Inherits top-level
                "delete": { "operationId": "deleteItem", "responses": { "204": { "description": "deleted" } } },
                // Explicit empty array override -> public
                "head": {
                    "operationId": "headItems",
                    "security": [],
                    "responses": { "200": { "description": "ok" } }
                },
                // Optional auth OR branch with `{}` -> allows anonymous -> must be allowlisted
                "options": {
                    "operationId": "optionsItems",
                    "security": [{ "bearerAuth": [] }, {}],
                    "responses": { "200": { "description": "ok" } }
                },
                // Single `{}` -> anonymous -> must be allowlisted
                "trace": {
                    "operationId": "traceItems",
                    "security": [{}],
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });

    let allowlist = [
        PublicOpenApiPath::try_new("HEAD", "/items").expect("valid"),
        PublicOpenApiPath::try_new("OPTIONS", "/items").expect("valid"),
        PublicOpenApiPath::try_new("TRACE", "/items").expect("valid"),
    ];
    audit_security_closure(&doc, &allowlist).expect("full multi-method security closure must pass");

    // Removing allowlist entries must fail for all three anonymous operations.
    let err = audit_security_closure(&doc, &[]).expect_err("unlisted public ops must fail");
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedOperation {
                path: "/items".to_owned(),
                method: OpenApiHttpMethod::Head,
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedOperation {
                path: "/items".to_owned(),
                method: OpenApiHttpMethod::Options,
                reason: AnonymousAccessReason::OptionalAnonymousBranch,
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedOperation {
                path: "/items".to_owned(),
                method: OpenApiHttpMethod::Trace,
                reason: AnonymousAccessReason::OptionalAnonymousBranch,
            })
    );

    // Redundant allowlist: nonexistent path/method AND protected operation.
    let redundant = [
        PublicOpenApiPath::try_new("HEAD", "/items").expect("valid"),
        PublicOpenApiPath::try_new("OPTIONS", "/items").expect("valid"),
        PublicOpenApiPath::try_new("TRACE", "/items").expect("valid"),
        PublicOpenApiPath::try_new("GET", "/items").expect("valid"),
        PublicOpenApiPath::try_new("POST", "/does-not-exist").expect("valid"),
    ];
    let err = audit_security_closure(&doc, &redundant).expect_err("redundant allowlist must fail");
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::PublicPathIsProtected {
                path: "/items".to_owned(),
                method: OpenApiHttpMethod::Get,
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::PublicPathNotFound {
                path: "/does-not-exist".to_owned(),
                method: OpenApiHttpMethod::Post,
            })
    );
}

#[test]
fn security_closure_rejects_missing_invalid_schemes_and_malformed_security_shapes() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Bad Sec", "version": "1.0.0" },
        "security": "not-an-array",
        "components": {
            "securitySchemes": {
                "validBearer": { "type": "http", "scheme": "bearer" },
                "brokenHttp": { "type": "http" },
                "brokenApiKey": { "type": "apiKey", "name": "X-Key", "in": "body" },
                "brokenOAuth": { "type": "oauth2", "flows": {} }
            }
        },
        "paths": {
            "/a": {
                // AND combination where one scheme is undeclared and one is invalidly declared
                "get": {
                    "operationId": "opA",
                    "security": [{ "validBearer": [], "missingScheme": [], "brokenHttp": [] }],
                    "responses": { "200": { "description": "ok" } }
                },
                // Non-object entry inside security array
                "post": {
                    "operationId": "opB",
                    "security": ["validBearer"],
                    "responses": { "200": { "description": "ok" } }
                },
                // Non-array scopes
                "put": {
                    "operationId": "opC",
                    "security": [{ "validBearer": "admin" }],
                    "responses": { "200": { "description": "ok" } }
                },
                // Non-string scope element
                "patch": {
                    "operationId": "opD",
                    "security": [{ "validBearer": [123] }],
                    "responses": { "200": { "description": "ok" } }
                },
                // Non-array security (null)
                "delete": {
                    "operationId": "opE",
                    "security": null,
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });

    // Even if `/a DELETE` is allowlisted, malformed `security: null` must be rejected!
    let allowlist = [PublicOpenApiPath::try_new("DELETE", "/a").expect("valid")];
    let err = audit_security_closure(&doc, &allowlist).expect_err("malformed security must fail");

    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::MalformedSecurityField {
            scope: SecurityScope::Document,
            ..
        }
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidSecurityScheme { name, .. } if name == "brokenHttp"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidSecurityScheme { name, .. } if name == "brokenApiKey"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidSecurityScheme { name, .. } if name == "brokenOAuth"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::UndeclaredSecurityScheme {
            scope: SecurityScope::Operation {
                method: OpenApiHttpMethod::Get,
                ..
            },
            scheme,
        } if scheme == "missingScheme"
    )));
    assert!(err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidReferencedSecurityScheme {
            scope: SecurityScope::Operation {
                method: OpenApiHttpMethod::Get,
                ..
            },
            scheme,
            ..
        } if scheme == "brokenHttp"
    )));
    for method in [
        OpenApiHttpMethod::Post,
        OpenApiHttpMethod::Put,
        OpenApiHttpMethod::Patch,
        OpenApiHttpMethod::Delete,
    ] {
        assert!(
            err.issues().iter().any(|i| matches!(
                i,
                SecurityAuditIssue::MalformedSecurityField {
                    scope: SecurityScope::Operation { method: m, .. },
                    ..
                } if *m == method
            )),
            "expected MalformedSecurityField for {method}, got {err}"
        );
    }
}

#[test]
fn security_closure_rejects_unconfigured_operations_when_no_top_level_security() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "No Top Sec", "version": "1.0.0" },
        "paths": {
            "/open": {
                "get": { "operationId": "open", "responses": { "200": { "description": "ok" } } }
            }
        }
    });

    let err = audit_security_closure(&doc, &[]).expect_err("unconfigured op must fail");
    assert_eq!(
        err.issues(),
        &[SecurityAuditIssue::UnprotectedOperation {
            path: "/open".to_owned(),
            method: OpenApiHttpMethod::Get,
            reason: AnonymousAccessReason::NoSecurityConfigured,
        }]
    );

    let public = [PublicOpenApiPath::try_new("GET", "/open").expect("valid")];
    assert!(audit_security_closure(&doc, &public).is_ok());
}

// ---------- Deterministic Canonical JSON & File Export Shell ----------

#[test]
fn canonical_json_is_insertion_order_independent_at_all_nesting_levels() {
    let mut inner_a = Map::new();
    inner_a.insert("z".to_owned(), json!(1));
    inner_a.insert("a".to_owned(), json!(2));

    let mut inner_b = Map::new();
    inner_b.insert("a".to_owned(), json!(2));
    inner_b.insert("z".to_owned(), json!(1));

    let mut doc_a = Map::new();
    doc_a.insert("paths".to_owned(), json!([{ "b": 1, "a": 2 }]));
    doc_a.insert("openapi".to_owned(), json!("3.1.0"));
    doc_a.insert("components".to_owned(), Value::Object(inner_a));

    let mut doc_b = Map::new();
    doc_b.insert("components".to_owned(), Value::Object(inner_b));
    doc_b.insert("openapi".to_owned(), json!("3.1.0"));
    doc_b.insert("paths".to_owned(), json!([{ "a": 2, "b": 1 }]));

    let va = Value::Object(doc_a);
    let vb = Value::Object(doc_b);

    let compact_a = to_canonical_json(&va).expect("compact a");
    let compact_b = to_canonical_json(&vb).expect("compact b");
    assert_eq!(compact_a, compact_b);
    assert_eq!(
        compact_a,
        r#"{"components":{"a":2,"z":1},"openapi":"3.1.0","paths":[{"a":2,"b":1}]}"#
    );

    let pretty_a = to_canonical_json_pretty(&va).expect("pretty a");
    let pretty_b = to_canonical_json_pretty(&vb).expect("pretty b");
    assert_eq!(pretty_a, pretty_b);
    assert_eq!(
        canonical_json_sha256(&va).expect("sha a"),
        canonical_json_sha256(&vb).expect("sha b")
    );
}

#[cfg(feature = "fs")]
#[test]
fn verify_or_export_openapi_detects_missing_and_drift_and_writes_canonically() {
    let dir = temp_test_dir("snapshot");
    let snapshot = dir.join("nested").join("openapi.json");
    let doc = minimal_valid_doc();

    // Verify before export -> MissingSnapshot
    let missing = verify_or_export_openapi(&doc, &snapshot, OpenApiExportMode::Verify)
        .expect_err("missing snapshot must fail");
    assert!(matches!(
        missing,
        OpenApiExportError::MissingSnapshot { .. }
    ));

    // First export -> Written
    let first = verify_or_export_openapi(&doc, &snapshot, OpenApiExportMode::Export)
        .expect("export must succeed");
    assert_eq!(first, OpenApiSnapshotOutcome::Written);

    // Second export -> UpToDate
    let second = verify_or_export_openapi(&doc, &snapshot, OpenApiExportMode::Export)
        .expect("idempotent export");
    assert_eq!(second, OpenApiSnapshotOutcome::UpToDate);

    // Verify -> UpToDate
    let verified = verify_or_export_openapi(&doc, &snapshot, OpenApiExportMode::Verify)
        .expect("verify must match");
    assert_eq!(verified, OpenApiSnapshotOutcome::UpToDate);

    // Mutate file -> Verify reports SnapshotDrift with diff line
    let mut drifted = doc.clone();
    drifted["info"]["version"] = json!("2.0.0");
    let drift_err = verify_or_export_openapi(&drifted, &snapshot, OpenApiExportMode::Verify)
        .expect_err("drifted doc must fail verify");
    assert!(matches!(
        drift_err,
        OpenApiExportError::SnapshotDrift {
            first_diff_line: Some(_),
            ..
        }
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn root_canonical_exports_work_consistently() {
    let doc = minimal_valid_doc();
    audit_openapi_31(&doc).expect("root audit works");
    let canonical = to_canonical_json(&doc).expect("root canonical works");
    assert!(canonical.starts_with('{'));

    #[cfg(feature = "fs")]
    {
        let dir = temp_test_dir("root-export");
        let snapshot = dir.join("openapi.json");
        let outcome =
            verify_or_export_openapi(&doc, &snapshot, OpenApiExportMode::Export).expect("export");
        assert_eq!(outcome, OpenApiSnapshotOutcome::Written);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn example_object_value_dollar_ref_is_not_treated_as_openapi_reference() {
    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Examples API", "version": "1.0.0" },
        "components": {
            "examples": {
                "SharedJsonSchemaExample": {
                    "summary": "Embedded JSON Schema payload with external $ref literal",
                    "value": {
                        "$ref": "https://example.com/external",
                        "nested": [{ "$ref": "#/components/schemas/NotARealTarget" }]
                    }
                }
            }
        },
        "paths": {
            "/schemas": {
                "get": {
                    "operationId": "getSchemaExample",
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "examples": [
                                            { "$ref": "https://example.com/external" }
                                        ]
                                    },
                                    "examples": {
                                        "inlineSchemaPayload": {
                                            "summary": "JSON Schema sample",
                                            "value": { "$ref": "https://example.com/external" }
                                        },
                                        "sharedRef": {
                                            "$ref": "#/components/examples/SharedJsonSchemaExample"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    });

    audit_openapi_31(&doc)
        .expect("$ref inside ExampleObject.value or JSON Schema examples[] must not fail audit");

    // Real dangling ReferenceObject under `examples.<name>.$ref` must still be caught!
    let mut broken = doc;
    broken["paths"]["/schemas"]["get"]["responses"]["200"]["content"]["application/json"]["examples"]
        ["brokenRef"] = json!({ "$ref": "#/components/examples/DoesNotExist" });
    let err = audit_openapi_31(&broken).expect_err("dangling example $ref must still fail");
    assert!(err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::DanglingRef { reference, .. }
            if reference == "#/components/examples/DoesNotExist"
    )));
}

#[test]
fn security_closure_resolves_path_item_refs_detects_cycles_and_audits_oas32_query_and_additional_ops()
 {
    // 1. PathItem `$ref` into `#/components/pathItems/...`, plus OAS 3.2 `query` & `additionalOperations`.
    let doc = json!({
        "openapi": "3.2.0",
        "info": { "title": "OAS 3.2 Sec API", "version": "1.0.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            },
            "pathItems": {
                "SharedLeaf": {
                    "get": {
                        "operationId": "sharedPublicGet",
                        "security": [],
                        "responses": { "200": { "description": "ok" } }
                    },
                    "query": {
                        "operationId": "sharedPublicQuery",
                        "security": [],
                        "responses": { "200": { "description": "ok" } }
                    },
                    "additionalOperations": {
                        "PROPFIND": {
                            "operationId": "sharedPublicPropfind",
                            "security": [],
                            "responses": { "207": { "description": "multi-status" } }
                        },
                        "LOCK": {
                            "operationId": "sharedProtectedLock",
                            "responses": { "200": { "description": "locked" } }
                        }
                    }
                },
                "SharedAlias": {
                    "$ref": "#/components/pathItems/SharedLeaf"
                }
            }
        },
        "paths": {
            "/dav": {
                "$ref": "#/components/pathItems/SharedAlias"
            }
        }
    });

    // Without allowlist: GET, QUERY, and PROPFIND behind PathItem $ref must ALL be caught!
    let err = audit_security_closure(&doc, &[]).expect_err("unprotected ops behind $ref must fail");
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedOperation {
                path: "/dav".to_owned(),
                method: OpenApiHttpMethod::Get,
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedOperation {
                path: "/dav".to_owned(),
                method: OpenApiHttpMethod::Query,
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::UnprotectedAdditionalOperation {
                path: "/dav".to_owned(),
                method: "PROPFIND".to_owned(),
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            })
    );

    // With exact allowlist covering GET, QUERY, and PROPFIND: passes!
    let allowlist = [
        PublicOpenApiPath::try_new("GET", "/dav").expect("valid"),
        PublicOpenApiPath::try_new("QUERY", "/dav").expect("valid"),
        PublicOpenApiPath::additional("PROPFIND", "/dav").expect("valid"),
    ];
    audit_security_closure(&doc, &allowlist)
        .expect("allowlisted PathItem $ref + QUERY + additionalOperations must pass");

    // Allowlisting protected `LOCK` or nonexistent `PURGE` fails as redundant!
    let redundant = [
        PublicOpenApiPath::try_new("GET", "/dav").expect("valid"),
        PublicOpenApiPath::try_new("QUERY", "/dav").expect("valid"),
        PublicOpenApiPath::additional("PROPFIND", "/dav").expect("valid"),
        PublicOpenApiPath::additional("LOCK", "/dav").expect("valid"),
        PublicOpenApiPath::additional("PURGE", "/dav").expect("valid"),
    ];
    let err = audit_security_closure(&doc, &redundant).expect_err("redundant entries must fail");
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::PublicAdditionalPathIsProtected {
                path: "/dav".to_owned(),
                method: "LOCK".to_owned(),
            })
    );
    assert!(
        err.issues()
            .contains(&SecurityAuditIssue::PublicAdditionalPathNotFound {
                path: "/dav".to_owned(),
                method: "PURGE".to_owned(),
            })
    );

    // 2. Cyclic PathItem `$ref` fails closed instead of looping forever.
    let cyclic = json!({
        "openapi": "3.1.0",
        "info": { "title": "Cyclic", "version": "1.0.0" },
        "components": {
            "pathItems": {
                "A": { "$ref": "#/components/pathItems/B" },
                "B": { "$ref": "#/components/pathItems/A" }
            }
        },
        "paths": {
            "/loop": { "$ref": "#/components/pathItems/A" }
        }
    });
    let cyclic_err =
        audit_security_closure(&cyclic, &[]).expect_err("cyclic pathItem $ref must fail closed");
    assert!(cyclic_err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/loop" && reason.contains("cyclic")
    )));
}

#[test]
fn openapi_audit_policy_getters_reflect_builder_configuration() {
    let policy = OpenApiAuditPolicy::strict()
        .with_kebab_case_exempt_path("/.well-known/jwks.json")
        .with_orphan_schema_check(false)
        .with_allow_external_refs(true)
        .with_forbid_untyped_object_schemas(true)
        .with_allow_openapi_32(true);
    assert!(policy.require_kebab_case_paths());
    assert!(
        policy
            .kebab_case_exempt_paths()
            .contains("/.well-known/jwks.json")
    );
    assert!(!policy.check_orphan_schemas());
    assert!(policy.allow_external_refs());
    assert!(policy.forbid_untyped_object_schemas());
    assert!(policy.allow_openapi_32());
}

#[test]
fn audit_openapi_31_resolves_path_item_refs_and_audits_additional_operations() {
    // 1. Valid OAS 3.2 document with PathItem $ref + sibling override + additionalOperations passes
    //    when allow_openapi_32 is enabled.
    let valid_32 = json!({
        "openapi": "3.2.0",
        "info": { "title": "OAS 3.2 Unified Audit API", "version": "1.0.0" },
        "components": {
            "pathItems": {
                "SharedResource": {
                    "parameters": [
                        { "name": "res_id", "in": "path", "required": true, "schema": { "type": "string" } }
                    ],
                    "get": {
                        "operationId": "getResource",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Resource" }
                                    }
                                }
                            }
                        }
                    },
                    "additionalOperations": {
                        "PROPFIND": {
                            "operationId": "propfindResource",
                            "responses": { "207": { "description": "multi-status" } }
                        }
                    }
                },
                "ResourceAlias": {
                    "$ref": "#/components/pathItems/SharedResource"
                }
            },
            "schemas": {
                "Resource": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } }
                }
            }
        },
        "paths": {
            "/resources/{res_id}": {
                "$ref": "#/components/pathItems/ResourceAlias"
            }
        }
    });

    // Default policy rejects 3.2.0; policy with allow_openapi_32(true) accepts it cleanly.
    assert!(audit_openapi_31(&valid_32).is_err());
    let policy_32 = OpenApiAuditPolicy::default()
        .with_allow_openapi_32(true)
        .with_forbid_untyped_object_schemas(true);
    audit_openapi_31_with_policy(&valid_32, &policy_32)
        .expect("valid OAS 3.2 document with PathItem $ref and additionalOperations must pass");

    // 2. Violations hidden inside `#/components/pathItems/...` $ref and `additionalOperations`
    //    must ALL be caught: duplicate operationId, missing path param, dangling $ref,
    //    and untyped object schema.
    let broken_ref_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Broken PathItem Ref API", "version": "1.0.0" },
        "components": {
            "pathItems": {
                "SharedBroken": {
                    "get": {
                        "operationId": "collidingId",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "object" }
                                    }
                                }
                            }
                        }
                    },
                    "additionalOperations": {
                        "PROPFIND": {
                            "operationId": "collidingId",
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": { "type": "object" }
                                    }
                                }
                            },
                            "responses": {
                                "207": {
                                    "description": "multi-status",
                                    "content": {
                                        "application/json": {
                                            "schema": { "$ref": "#/components/schemas/MissingInAdditional" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
        "paths": {
            "/dav/{node_id}": {
                "$ref": "#/components/pathItems/SharedBroken"
            }
        }
    });

    let strict_untyped = OpenApiAuditPolicy::default().with_forbid_untyped_object_schemas(true);
    let err = audit_openapi_31_with_policy(&broken_ref_doc, &strict_untyped)
        .expect_err("violations behind PathItem $ref and additionalOperations must fail");

    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::DuplicateAdditionalOperationId {
                operation_id: "collidingId".to_owned(),
                first_path: "/dav/{node_id}".to_owned(),
                first_method: "GET".to_owned(),
                duplicate_path: "/dav/{node_id}".to_owned(),
                duplicate_method: "PROPFIND".to_owned(),
            }),
        "expected DuplicateAdditionalOperationId, got {err}"
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::MissingPathParameter {
                path: "/dav/{node_id}".to_owned(),
                method: OpenApiHttpMethod::Get,
                parameter: "node_id".to_owned(),
            }),
        "expected MissingPathParameter on GET behind PathItem $ref, got {err}"
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::MissingAdditionalPathParameter {
                path: "/dav/{node_id}".to_owned(),
                method: "PROPFIND".to_owned(),
                parameter: "node_id".to_owned(),
            }),
        "expected MissingAdditionalPathParameter on PROPFIND behind PathItem $ref, got {err}"
    );
    assert!(
        err.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::DanglingRef { reference, .. }
                if reference == "#/components/schemas/MissingInAdditional"
        )),
        "expected DanglingRef inside additionalOperations, got {err}"
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::UntypedObjectSchema {
                location: "GET /dav/{node_id} response[200][application/json]".to_owned(),
            }),
        "expected UntypedObjectSchema on GET behind PathItem $ref, got {err}"
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::UntypedObjectSchema {
                location: "PROPFIND /dav/{node_id} requestBody[application/json]".to_owned(),
            }),
        "expected UntypedObjectSchema on PROPFIND requestBody behind PathItem $ref, got {err}"
    );

    // 3. Cyclic PathItem $ref fails closed in audit_openapi_31 just like security_closure.
    let cyclic = json!({
        "openapi": "3.1.0",
        "info": { "title": "Cyclic Audit", "version": "1.0.0" },
        "components": {
            "pathItems": {
                "A": { "$ref": "#/components/pathItems/B" },
                "B": { "$ref": "#/components/pathItems/A" }
            }
        },
        "paths": {
            "/loop": { "$ref": "#/components/pathItems/A" }
        }
    });
    let cyclic_err =
        audit_openapi_31(&cyclic).expect_err("cyclic pathItem $ref must fail closed in audit");
    assert!(cyclic_err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/loop" && reason.contains("cyclic")
    )));
}

#[cfg(feature = "fs")]
#[test]
fn atomic_export_creates_overwrites_and_leaves_no_temp_files() {
    let dir = temp_test_dir("atomic-export");
    let parent = dir.join("snapshots");
    let snapshot = parent.join("openapi.json");

    let doc_v1 = minimal_valid_doc();
    let outcome1 = verify_or_export_openapi(&doc_v1, &snapshot, OpenApiExportMode::Export)
        .expect("initial atomic export must succeed");
    assert_eq!(outcome1, OpenApiSnapshotOutcome::Written);

    // Overwrite existing snapshot with updated document.
    let mut doc_v2 = doc_v1;
    doc_v2["info"]["version"] = json!("2.0.0");
    let outcome2 = verify_or_export_openapi(&doc_v2, &snapshot, OpenApiExportMode::Export)
        .expect("atomic overwrite must succeed");
    assert_eq!(outcome2, OpenApiSnapshotOutcome::Written);

    // Verify reads back the exact v2 canonical content.
    let verified = verify_or_export_openapi(&doc_v2, &snapshot, OpenApiExportMode::Verify)
        .expect("verify after overwrite must pass");
    assert_eq!(verified, OpenApiSnapshotOutcome::UpToDate);

    // Ensure no `.openapi.json.tmp-*` leftover files exist in parent directory.
    let entries: Vec<String> = fs::read_dir(&parent)
        .expect("read snapshot dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(entries, vec!["openapi.json".to_owned()]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn additional_operations_rejects_fixed_http_methods_and_case_insensitive_duplicates() {
    // PublicOpenApiPath::additional rejects all 9 fixed OpenAPI HTTP methods (case-insensitive).
    for fixed in [
        "GET", "get", "Post", "PUT", "delete", "OPTIONS", "head", "PATCH", "trace", "QUERY",
    ] {
        assert!(
            matches!(
                PublicOpenApiPath::additional(fixed, "/items"),
                Err(PublicPathError::InvalidMethod { .. })
            ),
            "PublicOpenApiPath::additional must reject fixed method `{fixed}`"
        );
    }

    // Both structural audit and security closure reject fixed methods & case-insensitive duplicates
    // inside `additionalOperations`.
    let doc = json!({
        "openapi": "3.2.0",
        "info": { "title": "Additional Ops Guard API", "version": "1.0.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            }
        },
        "paths": {
            "/dav": {
                "additionalOperations": {
                    "GET": {
                        "operationId": "badFixedGet",
                        "responses": { "200": { "description": "ok" } }
                    },
                    "query": {
                        "operationId": "badFixedQuery",
                        "responses": { "200": { "description": "ok" } }
                    },
                    "PROPFIND": {
                        "operationId": "propfindUpper",
                        "responses": { "207": { "description": "ok" } }
                    },
                    "propfind": {
                        "operationId": "propfindLower",
                        "responses": { "207": { "description": "ok" } }
                    }
                }
            }
        }
    });

    let policy_32 = OpenApiAuditPolicy::default().with_allow_openapi_32(true);
    let audit_err = audit_openapi_31_with_policy(&doc, &policy_32).expect_err(
        "fixed methods and case-insensitive duplicates in additionalOperations must fail",
    );
    assert!(
        audit_err.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::InvalidAdditionalOperations { path, reason }
                if path == "/dav" && reason.contains("`GET`") && reason.contains("forbidden")
        )),
        "expected fixed GET rejection, got {audit_err}"
    );
    assert!(
        audit_err.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::InvalidAdditionalOperations { path, reason }
                if path == "/dav" && reason.contains("`query`") && reason.contains("forbidden")
        )),
        "expected fixed query rejection, got {audit_err}"
    );
    assert!(
        audit_err.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::InvalidAdditionalOperations { path, reason }
                if path == "/dav" && reason.contains("case-insensitive duplicate")
        )),
        "expected case-insensitive duplicate rejection, got {audit_err}"
    );

    let sec_err = audit_security_closure(&doc, &[])
        .expect_err("security closure must also reject fixed methods and duplicates");
    assert!(
        sec_err.issues().iter().any(|i| matches!(
            i,
            SecurityAuditIssue::InvalidAdditionalOperations { path, reason }
                if path == "/dav" && reason.contains("`GET`") && reason.contains("forbidden")
        )),
        "expected security closure fixed GET rejection, got {sec_err}"
    );
    assert!(
        sec_err.issues().iter().any(|i| matches!(
            i,
            SecurityAuditIssue::InvalidAdditionalOperations { path, reason }
                if path == "/dav" && reason.contains("case-insensitive duplicate")
        )),
        "expected security closure duplicate rejection, got {sec_err}"
    );
}

#[test]
fn path_item_ref_direct_self_cycle_and_max_depth_fail_closed() {
    // Direct self-cycle on first node: `/self` -> `#/paths/~1self`.
    let self_cycle = json!({
        "openapi": "3.1.0",
        "info": { "title": "Self Cycle", "version": "1.0.0" },
        "paths": {
            "/self": {
                "$ref": "#/paths/~1self"
            }
        }
    });
    let audit_err =
        audit_openapi_31(&self_cycle).expect_err("direct self-cycle on PathItem must fail closed");
    assert!(audit_err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/self" && reason.contains("cyclic")
    )));
    let sec_err = audit_security_closure(&self_cycle, &[])
        .expect_err("direct self-cycle on PathItem must fail closed in security closure");
    assert!(sec_err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/self" && reason.contains("cyclic")
    )));

    // Deep chain exceeding MAX_REF_DEPTH (64 hops -> 70 hops).
    let mut path_items = Map::new();
    for i in 0..70usize {
        let next = if i + 1 < 70 {
            json!({ "$ref": format!("#/components/pathItems/P{}", i + 1) })
        } else {
            json!({
                "get": {
                    "operationId": "deepLeaf",
                    "responses": { "200": { "description": "ok" } }
                }
            })
        };
        path_items.insert(format!("P{i}"), next);
    }
    let deep_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Deep Chain", "version": "1.0.0" },
        "components": {
            "pathItems": Value::Object(path_items)
        },
        "paths": {
            "/deep": { "$ref": "#/components/pathItems/P0" }
        }
    });
    let depth_err =
        audit_openapi_31(&deep_doc).expect_err("pathItem ref chain > MAX_REF_DEPTH must fail");
    assert!(depth_err.issues().iter().any(|i| matches!(
        i,
        OpenApiAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/deep" && reason.contains("maximum resolution depth")
    )));
    let sec_depth_err = audit_security_closure(&deep_doc, &[])
        .expect_err("pathItem ref chain > MAX_REF_DEPTH must fail in security closure");
    assert!(sec_depth_err.issues().iter().any(|i| matches!(
        i,
        SecurityAuditIssue::InvalidPathItemRef { path, reason }
            if path == "/deep" && reason.contains("maximum resolution depth")
    )));
}

#[test]
fn path_item_ref_merges_sibling_parameters_and_preserves_malformed_inner_fields() {
    // Component PathItem declares `{org_id}` path param; outer sibling adds `X-Trace-Id` header
    // parameter (plus a `$ref` parameter) without wiping out `org_id`.
    let merged_params_doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Merged Params API", "version": "1.0.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            },
            "parameters": {
                "OrgIdParam": {
                    "name": "org_id",
                    "in": "path",
                    "required": true,
                    "schema": { "type": "string" }
                }
            },
            "pathItems": {
                "OrgScoped": {
                    "parameters": [
                        { "$ref": "#/components/parameters/OrgIdParam" },
                        { "name": "X-Tenant", "in": "header", "required": false, "schema": { "type": "string" } }
                    ],
                    "get": {
                        "operationId": "getOrgResource",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        },
        "paths": {
            "/orgs/{org_id}/summary": {
                "$ref": "#/components/pathItems/OrgScoped",
                "parameters": [
                    { "name": "X-Trace-Id", "in": "header", "required": false, "schema": { "type": "string" } }
                ]
            }
        }
    });

    audit_openapi_31(&merged_params_doc)
        .expect("component path param `org_id` must be preserved when sibling adds header param");
    audit_security_closure(&merged_params_doc, &[])
        .expect("security closure must also pass on merged PathItem parameters");

    // Malformed inner `parameters` or `additionalOperations` must NOT be silently masked by outer siblings.
    let masked_bad_inner = json!({
        "openapi": "3.1.0",
        "info": { "title": "Inner Malformed API", "version": "1.0.0" },
        "security": [{ "bearerAuth": [] }],
        "components": {
            "securitySchemes": {
                "bearerAuth": { "type": "http", "scheme": "bearer" }
            },
            "pathItems": {
                "BadInner": {
                    "parameters": "not-an-array",
                    "additionalOperations": "not-an-object",
                    "get": {
                        "operationId": "getBadInner",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        },
        "paths": {
            "/broken": {
                "$ref": "#/components/pathItems/BadInner",
                "parameters": [],
                "additionalOperations": {}
            }
        }
    });

    let audit_err = audit_openapi_31(&masked_bad_inner)
        .expect_err("outer sibling must not mask malformed inner parameters/additionalOperations");
    assert!(
        audit_err
            .issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::InvalidParametersField { path, .. } if path == "/broken")),
        "expected InvalidParametersField preserved from inner PathItem, got {audit_err}"
    );
    assert!(
        audit_err
            .issues()
            .iter()
            .any(|i| matches!(i, OpenApiAuditIssue::InvalidAdditionalOperations { path, .. } if path == "/broken")),
        "expected InvalidAdditionalOperations preserved from inner PathItem, got {audit_err}"
    );
    let sec_err = audit_security_closure(&masked_bad_inner, &[]).expect_err(
        "security closure must also report unmasked malformed inner additionalOperations",
    );
    assert!(
        sec_err
            .issues()
            .iter()
            .any(|i| matches!(i, SecurityAuditIssue::InvalidAdditionalOperations { path, .. } if path == "/broken"))
    );
}

#[test]
fn untyped_object_schema_check_resolves_media_type_component_refs() {
    let doc = json!({
        "openapi": "3.2.0",
        "info": { "title": "MediaType Ref API", "version": "1.0.0" },
        "components": {
            "mediaTypes": {
                "UntypedJson": {
                    "schema": { "type": "object" }
                }
            }
        },
        "paths": {
            "/events": {
                "post": {
                    "operationId": "ingestEvent",
                    "requestBody": {
                        "content": {
                            "application/json": { "$ref": "#/components/mediaTypes/UntypedJson" }
                        }
                    },
                    "responses": {
                        "200": {
                            "description": "ok",
                            "content": {
                                "application/json": { "$ref": "#/components/mediaTypes/UntypedJson" }
                            }
                        }
                    }
                }
            }
        }
    });

    let policy = OpenApiAuditPolicy::default()
        .with_allow_openapi_32(true)
        .with_forbid_untyped_object_schemas(true);
    let err = audit_openapi_31_with_policy(&doc, &policy)
        .expect_err("untyped object schema behind mediaType $ref must be detected");
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::UntypedObjectSchema {
                location: "POST /events requestBody[application/json]".to_owned(),
            }),
        "expected UntypedObjectSchema on requestBody mediaType $ref, got {err}"
    );
    assert!(
        err.issues()
            .contains(&OpenApiAuditIssue::UntypedObjectSchema {
                location: "POST /events response[200][application/json]".to_owned(),
            }),
        "expected UntypedObjectSchema on response mediaType $ref, got {err}"
    );
}

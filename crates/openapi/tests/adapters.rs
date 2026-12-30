#![cfg_attr(
    any(feature = "schemars", feature = "axum"),
    expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")
)]
#[cfg(feature = "utoipa")]
mod utoipa_tests {
    use svrkit_openapi::{
        PublicOpenApiPath, UtoipaMergeError, UtoipaMerger, audit_openapi_31,
        audit_security_closure, merge_utoipa_documents,
    };
    use utoipa::openapi::path::{HttpMethod, OperationBuilder, PathItem, PathsBuilder};
    use utoipa::openapi::response::ResponseBuilder;
    use utoipa::openapi::schema::{ComponentsBuilder, ObjectBuilder, Type};
    use utoipa::openapi::security::{
        HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
    };
    use utoipa::openapi::tag::TagBuilder;
    use utoipa::openapi::{Info, OpenApi, OpenApiBuilder};

    fn make_base() -> OpenApi {
        OpenApiBuilder::new()
            .info(Info::new("Merged API", "1.0.0"))
            .security(Some(vec![SecurityRequirement::new(
                "bearerAuth",
                Vec::<String>::new(),
            )]))
            .components(Some(
                ComponentsBuilder::new()
                    .security_scheme(
                        "bearerAuth",
                        SecurityScheme::Http(
                            HttpBuilder::new().scheme(HttpAuthScheme::Bearer).build(),
                        ),
                    )
                    .schema(
                        "SharedItem",
                        ObjectBuilder::new()
                            .property("id", ObjectBuilder::new().schema_type(Type::String))
                            .build(),
                    )
                    .build(),
            ))
            .paths(
                PathsBuilder::new().path(
                    "/items",
                    PathItem::new(
                        HttpMethod::Get,
                        OperationBuilder::new()
                            .operation_id(Some("listItems"))
                            .response("200", ResponseBuilder::new().description("ok").build())
                            .build(),
                    ),
                ),
            )
            .build()
    }

    #[test]
    fn merges_distinct_methods_and_deduplicates_identical_schemas() {
        let fragment = OpenApiBuilder::new()
            .info(Info::new("Fragment", "1.0.0"))
            .components(Some(
                ComponentsBuilder::new()
                    .schema(
                        "SharedItem",
                        ObjectBuilder::new()
                            .property("id", ObjectBuilder::new().schema_type(Type::String))
                            .build(),
                    )
                    .build(),
            ))
            .paths(
                PathsBuilder::new()
                    .path(
                        "/items",
                        PathItem::new(
                            HttpMethod::Post,
                            OperationBuilder::new()
                                .operation_id(Some("createItem"))
                                .response(
                                    "201",
                                    ResponseBuilder::new()
                                        .description("created")
                                        .content(
                                            "application/json",
                                            utoipa::openapi::ContentBuilder::new()
                                                .schema(Some(
                                                    utoipa::openapi::Ref::from_schema_name(
                                                        "SharedItem",
                                                    ),
                                                ))
                                                .build(),
                                        )
                                        .build(),
                                )
                                .build(),
                        ),
                    )
                    .path(
                        "/health",
                        PathItem::new(
                            HttpMethod::Get,
                            OperationBuilder::new()
                                .operation_id(Some("health"))
                                .security(SecurityRequirement::default())
                                .response("200", ResponseBuilder::new().description("ok").build())
                                .build(),
                        ),
                    ),
            )
            .build();

        let merged = merge_utoipa_documents(make_base(), [fragment]).expect("merge must succeed");
        let value = serde_json::to_value(&merged).expect("serialize merged");

        audit_openapi_31(&value).expect("merged utoipa doc must pass OAS 3.1 audit");
        let public = [PublicOpenApiPath::try_new("GET", "/health").expect("valid")];
        audit_security_closure(&value, &public)
            .expect("merged utoipa doc must pass security closure");
    }

    #[test]
    fn rejects_duplicate_method_and_leaves_merger_unchanged() {
        let mut merger = UtoipaMerger::new(make_base());
        let duplicate = OpenApiBuilder::new()
            .paths(
                PathsBuilder::new()
                    .path(
                        "/extra",
                        PathItem::new(
                            HttpMethod::Get,
                            OperationBuilder::new().operation_id(Some("extra")).build(),
                        ),
                    )
                    .path(
                        "/items",
                        PathItem::new(
                            HttpMethod::Get,
                            OperationBuilder::new()
                                .operation_id(Some("duplicateListItems"))
                                .build(),
                        ),
                    ),
            )
            .build();

        let err = merger
            .merge(duplicate)
            .expect_err("duplicate GET /items must fail");
        assert_eq!(
            err,
            UtoipaMergeError::DuplicatePathMethod {
                path: "/items".to_owned(),
                method: "GET".to_owned(),
            }
        );
        // Atomic rollback: `/extra` must not have been partially inserted.
        assert!(merger.openapi().paths.get_path_item("/extra").is_none());
    }

    #[test]
    fn rejects_conflicting_schema_security_scheme_and_tag() {
        let conflicting_schema = OpenApiBuilder::new()
            .components(Some(
                ComponentsBuilder::new()
                    .schema(
                        "SharedItem",
                        ObjectBuilder::new()
                            .property("id", ObjectBuilder::new().schema_type(Type::Integer))
                            .build(),
                    )
                    .build(),
            ))
            .build();

        let err = merge_utoipa_documents(make_base(), [conflicting_schema])
            .err()
            .expect("conflicting schema must fail");
        assert_eq!(
            err,
            UtoipaMergeError::ConflictingSchema {
                name: "SharedItem".to_owned(),
            }
        );

        let conflicting_sec = OpenApiBuilder::new()
            .components(Some(
                ComponentsBuilder::new()
                    .security_scheme(
                        "bearerAuth",
                        SecurityScheme::Http(
                            HttpBuilder::new().scheme(HttpAuthScheme::Basic).build(),
                        ),
                    )
                    .build(),
            ))
            .build();
        let err = merge_utoipa_documents(make_base(), [conflicting_sec])
            .err()
            .expect("conflicting security scheme must fail");
        assert_eq!(
            err,
            UtoipaMergeError::ConflictingSecurityScheme {
                name: "bearerAuth".to_owned(),
            }
        );

        let mut base = make_base();
        base.tags = Some(vec![
            TagBuilder::new()
                .name("items")
                .description(Some("v1"))
                .build(),
        ]);
        let conflicting_tag = OpenApiBuilder::new()
            .tags(Some(vec![
                TagBuilder::new()
                    .name("items")
                    .description(Some("v2"))
                    .build(),
            ]))
            .build();
        let err = merge_utoipa_documents(base, [conflicting_tag])
            .err()
            .expect("conflicting tag must fail");
        assert_eq!(
            err,
            UtoipaMergeError::ConflictingTag {
                name: "items".to_owned(),
            }
        );
    }
}

#[cfg(feature = "schemars")]
mod schemars_tests {
    use schemars::r#gen::SchemaSettings;
    use schemars::{JsonSchema, schema_for};
    use serde_json::json;
    use svrkit_openapi::{
        SchemarsNormalizeError, audit_openapi_31, insert_normalized_schemas, normalize_root_schema,
        normalize_schema_for,
    };

    #[derive(serde::Serialize, JsonSchema)]
    struct ChildRecord {
        label: String,
    }

    #[derive(serde::Serialize, JsonSchema)]
    struct ParentRecord {
        id: String,
        nickname: Option<String>,
        child: ChildRecord,
        optional_child: Option<ChildRecord>,
        pair: (String, i32),
    }

    #[test]
    fn normalizes_draft07_and_openapi30_root_schemas_into_openapi31() {
        // Default Draft-07 schema_for! uses `$schema` and `#/definitions/...` and tuple `items: [...]`.
        let draft07 = schema_for!(ParentRecord);
        let bundle = normalize_root_schema(&draft07).expect("normalize draft07");

        assert_eq!(bundle.root_name.as_deref(), Some("ParentRecord"));
        assert!(bundle.root_schema.get("$schema").is_none());
        assert!(bundle.root_schema.get("definitions").is_none());
        assert!(bundle.definitions.contains_key("ChildRecord"));
        assert_eq!(
            bundle.root_schema["properties"]["child"]["$ref"],
            json!("#/components/schemas/ChildRecord")
        );
        assert!(
            bundle.root_schema["properties"]["pair"]
                .get("prefixItems")
                .is_some()
        );

        // OpenAPI 3.0 `nullable: true` must be converted to OAS 3.1 nullability without `nullable`.
        let oas30 = SchemaSettings::openapi3()
            .into_generator()
            .into_root_schema_for::<ParentRecord>();
        let bundle30 = normalize_root_schema(&oas30).expect("normalize oas30");
        let serialized = serde_json::to_string(&bundle30.root_schema).expect("json");
        assert!(
            !serialized.contains("\"nullable\""),
            "normalized OAS 3.1 schema must not retain OAS 3.0 `nullable`: {serialized}"
        );
        assert_eq!(
            bundle30.root_schema["properties"]["nickname"]["type"],
            json!(["string", "null"])
        );
    }

    #[test]
    fn normalized_schemas_insert_into_doc_and_pass_audit_and_reject_conflicts() {
        let bundle = normalize_schema_for::<ParentRecord>().expect("normalize");
        let mut doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Schema API", "version": "1.0.0" },
            "paths": {
                "/records": {
                    "get": {
                        "operationId": "getRecord",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/ParentRecord" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        insert_normalized_schemas(&mut doc, &bundle, None).expect("insert schemas");
        // Idempotent duplicate insert succeeds.
        insert_normalized_schemas(&mut doc, &bundle, None).expect("idempotent insert");
        audit_openapi_31(&doc).expect("doc with normalized schemars definitions must pass audit");

        // Conflicting schema definition is rejected atomically.
        let mut conflicting = bundle.clone();
        conflicting.root_schema = json!({ "type": "string" });
        let err = insert_normalized_schemas(&mut doc, &conflicting, Some("ParentRecord"))
            .expect_err("conflicting schema insert must fail");
        assert!(matches!(
            err,
            SchemarsNormalizeError::ConflictingSchema { name } if name == "ParentRecord"
        ));
    }

    #[test]
    fn recursively_hoists_nested_subschema_defs_and_definitions_before_rewriting_refs() {
        // Construct a RootSchema containing nested `$defs` inside a property sub-schema AND
        // nested `definitions` inside a top-level definition.
        let root_json = json!({
            "title": "OuterEnvelope",
            "type": "object",
            "properties": {
                "payload": {
                    "type": "object",
                    "$defs": {
                        "NestedLeaf": {
                            "type": "object",
                            "properties": {
                                "code": { "type": "string" }
                            }
                        }
                    },
                    "properties": {
                        "leaf": { "$ref": "#/properties/payload/$defs/NestedLeaf" },
                        "leafShort": { "$ref": "#/$defs/NestedLeaf" }
                    }
                },
                "wrapper": { "$ref": "#/definitions/Wrapper" }
            },
            "definitions": {
                "Wrapper": {
                    "type": "object",
                    "definitions": {
                        "DeepItem": {
                            "type": "integer"
                        }
                    },
                    "properties": {
                        "count": { "$ref": "#/definitions/Wrapper/definitions/DeepItem" }
                    }
                }
            }
        });

        let root_schema: schemars::schema::RootSchema =
            serde_json::from_value(root_json).expect("deserialize RootSchema");
        let bundle = normalize_root_schema(&root_schema).expect("normalize nested defs");

        // All nested definitions must be hoisted to bundle.definitions.
        assert!(bundle.definitions.contains_key("Wrapper"));
        assert!(bundle.definitions.contains_key("NestedLeaf"));
        assert!(bundle.definitions.contains_key("DeepItem"));

        // Zero remaining `$defs` or `definitions` inside root_schema or hoisted definitions.
        let serialized_root = serde_json::to_string(&bundle.root_schema).expect("serialize root");
        assert!(!serialized_root.contains("\"$defs\""));
        assert!(!serialized_root.contains("\"definitions\""));
        assert_eq!(
            bundle.root_schema["properties"]["payload"]["properties"]["leaf"]["$ref"],
            json!("#/components/schemas/NestedLeaf")
        );
        assert_eq!(
            bundle.root_schema["properties"]["payload"]["properties"]["leafShort"]["$ref"],
            json!("#/components/schemas/NestedLeaf")
        );
        assert_eq!(
            bundle.definitions["Wrapper"]["properties"]["count"]["$ref"],
            json!("#/components/schemas/DeepItem")
        );

        // Inserting into an OpenAPI 3.1 doc passes full structural audit.
        let mut doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Nested Defs API", "version": "1.0.0" },
            "paths": {
                "/envelopes": {
                    "get": {
                        "operationId": "getEnvelope",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/OuterEnvelope" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });
        insert_normalized_schemas(&mut doc, &bundle, None).expect("insert nested bundle");
        audit_openapi_31(&doc).expect("doc with hoisted nested defs must pass audit");
    }
}

#[cfg(feature = "axum")]
mod axum_tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::{Map, Value, json};
    use svrkit_core::to_canonical_json;
    use svrkit_openapi::{
        AnonymousAccessReason, OpenApiAuditIssue, OpenApiAuditPolicy, OpenApiHttpMethod,
        OpenApiRouteError, PublicOpenApiPath, SecurityAuditIssue, openapi_audited_router,
        openapi_router, openapi_router_with_policy,
    };
    use tower::ServiceExt as _;

    fn compliant_doc() -> Value {
        json!({
            "paths": {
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
            },
            "components": {
                "schemas": {
                    "Item": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "id": { "type": "string" }
                        }
                    }
                }
            },
            "info": { "version": "1.0.0", "title": "Items API" },
            "openapi": "3.1.0"
        })
    }

    #[test]
    fn openapi_router_rejects_surface_valid_31_doc_with_dangling_ref_at_assembly_time() {
        // Surface-valid OpenAPI 3.1 shape (`openapi: "3.1.0"`, `info`, `paths`),
        // but contains a dangling `$ref`.
        let dangling_ref_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Broken Ref API", "version": "1.0.0" },
            "paths": {
                "/widgets": {
                    "get": {
                        "operationId": "listWidgets",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/MissingWidget" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        });

        let err = openapi_router::<()>("/openapi.json", &dangling_ref_doc)
            .expect_err("dangling $ref must be rejected at assembly time");
        let OpenApiRouteError::InvalidDocument(audit_err) = err else {
            panic!("expected InvalidDocument error, got {err:?}");
        };
        assert!(audit_err.issues().iter().any(|issue| matches!(
            issue,
            OpenApiAuditIssue::DanglingRef { reference, .. }
                if reference == "#/components/schemas/MissingWidget"
        )));
    }

    #[test]
    fn openapi_router_rejects_surface_valid_31_doc_with_operation_id_violations_at_assembly_time() {
        // Surface-valid OpenAPI 3.1 shape (`openapi: "3.1.0"`, `info`, `paths`),
        // but violates `operationId` non-empty and global uniqueness invariants.
        let bad_op_id_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Broken OpId API", "version": "1.0.0" },
            "paths": {
                "/orders": {
                    "get": {
                        "operationId": "dupOp",
                        "responses": { "200": { "description": "ok" } }
                    },
                    "post": {
                        "responses": { "201": { "description": "created" } }
                    }
                },
                "/invoices": {
                    "get": {
                        "operationId": "dupOp",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });

        let err = openapi_router::<()>("/openapi.json", &bad_op_id_doc)
            .expect_err("missing/duplicate operationId must be rejected at assembly time");
        let OpenApiRouteError::InvalidDocument(audit_err) = err else {
            panic!("expected InvalidDocument error, got {err:?}");
        };
        assert!(
            audit_err
                .issues()
                .contains(&OpenApiAuditIssue::MissingOrEmptyOperationId {
                    path: "/orders".to_owned(),
                    method: OpenApiHttpMethod::Post,
                })
        );
        assert!(
            audit_err
                .issues()
                .contains(&OpenApiAuditIssue::DuplicateOperationId {
                    operation_id: "dupOp".to_owned(),
                    first_path: "/invoices".to_owned(),
                    first_method: OpenApiHttpMethod::Get,
                    duplicate_path: "/orders".to_owned(),
                    duplicate_method: OpenApiHttpMethod::Get,
                })
        );
    }

    #[test]
    fn openapi_router_rejects_malformed_mount_paths() {
        let doc = compliant_doc();
        for bad_path in [
            "",
            "openapi.json",
            "/openapi .json",
            "/openapi.json?v=1",
            "/openapi.json#frag",
            "/api//openapi.json",
            "/api/{version}/openapi.json",
        ] {
            let err = openapi_router::<()>(bad_path, &doc)
                .expect_err("malformed mount path must be rejected");
            assert!(
                matches!(err, OpenApiRouteError::InvalidPath { .. }),
                "expected InvalidPath for `{bad_path}`, got {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn openapi_router_serves_stable_canonical_json_for_compliant_doc_and_stateful_merge() {
        #[derive(Clone)]
        struct AppState;

        let doc_a = compliant_doc();

        // Build semantically identical document with reversed top-level key insertion order.
        let mut info_b = Map::new();
        info_b.insert("title".to_owned(), json!("Items API"));
        info_b.insert("version".to_owned(), json!("1.0.0"));

        let mut doc_b_map = Map::new();
        doc_b_map.insert("openapi".to_owned(), json!("3.1.0"));
        doc_b_map.insert("info".to_owned(), Value::Object(info_b));
        doc_b_map.insert("components".to_owned(), doc_a["components"].clone());
        doc_b_map.insert("paths".to_owned(), doc_a["paths"].clone());
        let doc_b = Value::Object(doc_b_map);

        let app_a: Router = Router::<AppState>::new()
            .merge(
                openapi_router::<AppState>("/openapi.json", &doc_a)
                    .expect("compliant doc_a mounts cleanly"),
            )
            .with_state(AppState);
        let app_b: Router =
            openapi_router("/openapi.json", &doc_b).expect("compliant doc_b mounts cleanly");

        let resp_a = app_a
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp_a.status(), StatusCode::OK);
        assert_eq!(
            resp_a.headers().get("content-type").expect("ct"),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            resp_a.headers().get("cache-control").expect("cc"),
            "no-store"
        );
        assert_eq!(
            resp_a
                .headers()
                .get("x-content-type-options")
                .expect("nosniff"),
            "nosniff"
        );
        let body_a = resp_a.into_body().collect().await.expect("body").to_bytes();

        let resp_b = app_b
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp_b.status(), StatusCode::OK);
        let body_b = resp_b.into_body().collect().await.expect("body").to_bytes();

        let text_a = String::from_utf8(body_a.to_vec()).expect("utf8");
        let text_b = String::from_utf8(body_b.to_vec()).expect("utf8");
        assert_eq!(text_a, text_b);
        assert_eq!(text_a, to_canonical_json(&doc_a).expect("canonical"));
        let parsed: Value = serde_json::from_str(&text_a).expect("valid json");
        assert_eq!(parsed, doc_a);

        // Non-GET methods are rejected with 405 Method Not Allowed.
        let post_resp = app_a
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn openapi_router_with_policy_supports_custom_audit_policy() {
        let doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Policy API", "version": "1.0.0" },
            "components": {
                "schemas": {
                    "UnusedSchema": { "type": "string" }
                }
            },
            "paths": {
                "/v1/userOrders": {
                    "get": {
                        "operationId": "listUserOrders",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });

        // Default policy rejects orphan schema.
        let default_err = openapi_router::<()>("/openapi.json", &doc)
            .expect_err("default policy must reject orphan schema");
        assert!(matches!(
            default_err,
            OpenApiRouteError::InvalidDocument(ref e)
                if e.issues().contains(&OpenApiAuditIssue::OrphanSchema {
                    name: "UnusedSchema".to_owned(),
                })
        ));

        // Strict policy without orphan check rejects non-kebab path segment.
        let strict_no_orphan = OpenApiAuditPolicy::strict().with_orphan_schema_check(false);
        let strict_err = openapi_router_with_policy::<()>("/openapi.json", &doc, &strict_no_orphan)
            .expect_err("strict policy must reject camelCase path");
        assert!(matches!(
            strict_err,
            OpenApiRouteError::InvalidDocument(ref e)
                if e.issues().contains(&OpenApiAuditIssue::NonKebabCasePathSegment {
                    path: "/v1/userOrders".to_owned(),
                    segment: "userOrders".to_owned(),
                })
        ));

        // Relaxed policy allows mounting and serving.
        let relaxed = OpenApiAuditPolicy::default().with_orphan_schema_check(false);
        let app: Router = openapi_router_with_policy("/openapi.json", &doc, &relaxed)
            .expect("relaxed policy allows doc");
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn openapi_audited_router_rejects_undeclared_anonymous_ops_and_mounts_when_closed() {
        let doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Audited Route API", "version": "1.0.0" },
            "security": [{ "bearerAuth": [] }],
            "components": {
                "securitySchemes": {
                    "bearerAuth": { "type": "http", "scheme": "bearer" }
                }
            },
            "paths": {
                "/health": {
                    "get": {
                        "operationId": "healthCheck",
                        "security": [],
                        "responses": { "200": { "description": "ok" } }
                    }
                },
                "/orders": {
                    "get": {
                        "operationId": "listOrders",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });

        let policy = OpenApiAuditPolicy::strict();

        // Missing `/health` from public_paths fails closed at assembly time with SecurityAudit.
        let err = openapi_audited_router::<()>("/openapi.json", &doc, &policy, &[])
            .expect_err("undeclared anonymous op must be rejected at assembly time");
        let OpenApiRouteError::SecurityAudit(sec_err) = err else {
            panic!("expected SecurityAudit error, got {err:?}");
        };
        assert_eq!(
            sec_err.issues(),
            &[SecurityAuditIssue::UnprotectedOperation {
                path: "/health".to_owned(),
                method: OpenApiHttpMethod::Get,
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            }]
        );

        // Providing exact public_paths allowlist succeeds and serves canonical JSON.
        let allowlist = [PublicOpenApiPath::try_new("GET", "/health").expect("valid")];
        let app: Router = openapi_audited_router("/openapi.json", &doc, &policy, &allowlist)
            .expect("audited router mounts when both structural and security audits pass");
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
    }
}

#[cfg(feature = "scalar")]
mod scalar_tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::json;
    use svrkit_openapi::{
        AnonymousAccessReason, OpenApiAuditIssue, OpenApiAuditPolicy, OpenApiHttpMethod,
        PublicOpenApiPath, ScalarConfig, ScalarConfigError, SecurityAuditIssue, render_scalar_html,
        scalar_audited_docs_router, scalar_docs_router, scalar_docs_router_with_policy,
        scalar_ui_router,
    };
    use tower::ServiceExt as _;

    #[test]
    fn scalar_config_validation_csp_no_inline_script_and_xss_escaping() {
        for bad_url in [
            "",
            "   ",
            "relative/openapi.json",
            "javascript:alert(1)",
            "JAVASCRIPT:alert(1)",
            "data:text/javascript,alert(1)",
            "vbscript:msgbox(1)",
            "http://example.com/openapi.json",
            "//evil.example.com/openapi.json",
            "/api//openapi.json",
            "/\\evil.example.com/openapi.json",
            "/openapi.json\" onload=\"alert(1)",
            "/openapi.json'><script>",
            "/openapi.json\r\nX-Injected: 1",
            "https://",
            "https://user:pass@example.com/openapi.json",
        ] {
            assert!(
                matches!(
                    ScalarConfig::try_new(bad_url),
                    Err(ScalarConfigError::InvalidSetting {
                        field: "spec_url",
                        ..
                    })
                ),
                "spec_url must reject `{bad_url}`"
            );
            let mut bad_script = ScalarConfig::try_new("/openapi.json").expect("valid");
            bad_script.script_url = bad_url.to_owned();
            assert!(
                matches!(
                    bad_script.validate(),
                    Err(ScalarConfigError::InvalidSetting {
                        field: "script_url",
                        ..
                    })
                ),
                "script_url must reject `{bad_url}`"
            );
        }

        let mut bad_custom = ScalarConfig::try_new("/openapi.json").expect("valid");
        bad_custom.custom_configuration = Some(json!(["not-an-object"]));
        assert!(matches!(
            bad_custom.validate(),
            Err(ScalarConfigError::CustomConfigNotObject)
        ));

        let mut config = ScalarConfig::try_new("/openapi.json").expect("valid");
        config.title = "Docs <script>alert(1)</script>".to_owned();
        config.theme = Some("moon".to_owned());
        config.custom_configuration = Some(json!({ "customCss": "</script><img src=x>" }));
        config.validate().expect("valid config");

        assert_eq!(config.script_url, "/_openapi/scalar.js");
        assert_eq!(config.theme.as_deref(), Some("moon"));
        assert!(config.custom_configuration.is_some());

        let html = render_scalar_html(&config).expect("render");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("cdn.jsdelivr.net"));
        assert!(!html.contains("document.getElementById"));
        assert!(!html.contains("<script>"));
        assert!(html.contains(r#"src="/_openapi/scalar.js""#));
        assert!(html.contains("&lt;/script&gt;&lt;img src=x&gt;"));

        // Explicit https:// URLs are accepted when explicitly configured.
        let mut https_cfg = ScalarConfig::try_new("https://api.example.com/openapi.json")
            .expect("valid https spec_url");
        https_cfg.script_url = "https://assets.example.com/scalar.js".to_owned();
        https_cfg.validate().expect("valid https script_url");
        assert_eq!(https_cfg.script_url, "https://assets.example.com/scalar.js");
    }

    #[tokio::test]
    async fn scalar_ui_and_docs_routers_serve_html_and_canonical_json_with_state() {
        #[derive(Clone)]
        struct AppState;

        let doc = json!({
            "paths": {},
            "openapi": "3.1.0",
            "info": { "version": "1.0.0", "title": "Scalar Demo" }
        });

        let mut config = ScalarConfig::try_new("/openapi.json").expect("valid");
        config.title = "Scalar Demo".to_owned();

        // Rejects colliding routes.
        assert!(matches!(
            scalar_docs_router::<AppState>("/docs", "/docs", &doc, config.clone()),
            Err(ScalarConfigError::CollidingRoutePaths { .. })
        ));

        let app: Router = scalar_docs_router::<AppState>("/docs", "/openapi.json", &doc, config)
            .expect("build docs router")
            .merge(
                scalar_ui_router::<AppState>(
                    "/alt-docs",
                    ScalarConfig::try_new("/openapi.json").expect("valid"),
                )
                .expect("build ui router"),
            )
            .with_state(AppState);

        let docs_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/docs")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(docs_resp.status(), StatusCode::OK);
        assert_eq!(
            docs_resp.headers().get("content-type").expect("ct"),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            docs_resp.headers().get("cache-control").expect("cc"),
            "no-store"
        );
        assert_eq!(
            docs_resp
                .headers()
                .get("x-content-type-options")
                .expect("nosniff"),
            "nosniff"
        );
        let csp = docs_resp
            .headers()
            .get("content-security-policy")
            .expect("csp header")
            .to_str()
            .expect("csp utf8");
        assert!(csp.contains("script-src 'self'"));
        assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
        let docs_body = docs_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let docs_str = String::from_utf8(docs_body.to_vec()).expect("utf8");
        assert!(docs_str.contains("Scalar Demo"));
        assert!(docs_str.contains("/openapi.json"));
        assert!(docs_str.contains("/_openapi/scalar.js"));
        assert!(!docs_str.contains("cdn.jsdelivr.net"));
        assert!(!docs_str.contains("<script>"));

        let spec_resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(spec_resp.status(), StatusCode::OK);
        assert_eq!(
            spec_resp.headers().get("content-type").expect("ct"),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            spec_resp.headers().get("cache-control").expect("cc"),
            "no-store"
        );
        assert_eq!(
            spec_resp
                .headers()
                .get("x-content-type-options")
                .expect("nosniff"),
            "nosniff"
        );
        let spec_body = spec_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        assert_eq!(
            String::from_utf8(spec_body.to_vec()).expect("utf8"),
            r#"{"info":{"title":"Scalar Demo","version":"1.0.0"},"openapi":"3.1.0","paths":{}}"#
        );
    }

    #[tokio::test]
    async fn scalar_docs_router_shares_assembly_time_audit_and_supports_custom_policy() {
        let invalid_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Invalid Scalar Spec", "version": "1.0.0" },
            "paths": {
                "/a": {
                    "get": {
                        "operationId": "sameOp",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Missing" }
                                    }
                                }
                            }
                        }
                    }
                },
                "/b": {
                    "get": {
                        "operationId": "sameOp",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });

        let config = ScalarConfig::try_new("/openapi.json").expect("valid");
        let err = scalar_docs_router::<()>("/docs", "/openapi.json", &invalid_doc, config.clone())
            .expect_err("invalid doc must be rejected by scalar_docs_router");
        let ScalarConfigError::InvalidDocument(audit_err) = err else {
            panic!("expected InvalidDocument, got {err:?}");
        };
        assert!(audit_err.issues().iter().any(|i| matches!(
            i,
            OpenApiAuditIssue::DanglingRef { reference, .. }
                if reference == "#/components/schemas/Missing"
        )));
        assert!(
            audit_err
                .issues()
                .iter()
                .any(|i| matches!(i, OpenApiAuditIssue::DuplicateOperationId { .. }))
        );

        // Policy-aware Scalar docs route.
        let camel_doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Policy Scalar", "version": "1.0.0" },
            "paths": {
                "/v1/userOrders": {
                    "get": {
                        "operationId": "listOrders",
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });
        assert!(matches!(
            scalar_docs_router_with_policy::<()>(
                "/docs",
                "/openapi.json",
                &camel_doc,
                &OpenApiAuditPolicy::strict(),
                config.clone()
            ),
            Err(ScalarConfigError::InvalidDocument(_))
        ));

        let app: Router = scalar_docs_router_with_policy(
            "/docs",
            "/openapi.json",
            &camel_doc,
            &OpenApiAuditPolicy::default(),
            config,
        )
        .expect("default policy allows non-kebab path");
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn scalar_docs_router_rejects_mismatched_local_spec_url_and_audits_security_closure() {
        let doc = json!({
            "openapi": "3.1.0",
            "info": { "title": "Audited Scalar API", "version": "1.0.0" },
            "security": [{ "bearerAuth": [] }],
            "components": {
                "securitySchemes": {
                    "bearerAuth": { "type": "http", "scheme": "bearer" }
                }
            },
            "paths": {
                "/health": {
                    "get": {
                        "operationId": "getHealth",
                        "security": [],
                        "responses": { "200": { "description": "ok" } }
                    }
                }
            }
        });

        // 1. Local relative `config.spec_url` mismatching `spec_path` is rejected to prevent UI 404.
        let mismatched_cfg = ScalarConfig::try_new("/v1/openapi.json").expect("valid");
        let mismatch_err =
            scalar_docs_router::<()>("/docs", "/openapi.json", &doc, mismatched_cfg.clone())
                .expect_err("mismatched local spec_url must be rejected");
        assert!(matches!(
            mismatch_err,
            ScalarConfigError::MismatchedSpecUrl {
                ref spec_url,
                ref spec_path,
            } if spec_url == "/v1/openapi.json" && spec_path == "/openapi.json"
        ));

        // Trailing-slash mismatch is also rejected.
        let trailing_slash_cfg = ScalarConfig::try_new("/openapi.json/").expect("valid");
        assert!(matches!(
            scalar_docs_router::<()>("/docs", "/openapi.json", &doc, trailing_slash_cfg),
            Err(ScalarConfigError::MismatchedSpecUrl {
                ref spec_url,
                ref spec_path,
            }) if spec_url == "/openapi.json/" && spec_path == "/openapi.json"
        ));

        // Query-string cache-busting on the matching local path is accepted.
        let query_cfg = ScalarConfig::try_new("/openapi.json?v=1").expect("valid");
        assert!(scalar_docs_router::<()>("/docs", "/openapi.json", &doc, query_cfg).is_ok());

        // Explicit `https://` spec_url (e.g. behind reverse proxy prefix) is allowed.
        let https_cfg =
            ScalarConfig::try_new("https://api.example.com/prefix/openapi.json").expect("valid");
        assert!(scalar_docs_router::<()>("/docs", "/openapi.json", &doc, https_cfg).is_ok());

        // 2. `scalar_audited_docs_router` rejects undeclared anonymous operation at assembly time.
        let matching_cfg = ScalarConfig::try_new("/openapi.json").expect("valid");
        let sec_err = scalar_audited_docs_router::<()>(
            "/docs",
            "/openapi.json",
            &doc,
            &OpenApiAuditPolicy::strict(),
            &[],
            matching_cfg.clone(),
        )
        .expect_err("undeclared anonymous operation must be rejected");
        let ScalarConfigError::SecurityAudit(sec_audit) = sec_err else {
            panic!("expected SecurityAudit error, got {sec_err:?}");
        };
        assert_eq!(
            sec_audit.issues(),
            &[SecurityAuditIssue::UnprotectedOperation {
                path: "/health".to_owned(),
                method: OpenApiHttpMethod::Get,
                reason: AnonymousAccessReason::ExplicitEmptySecurity,
            }]
        );

        // 3. Passing matching allowlist mounts both `/docs` and `/openapi.json`.
        let allowlist = [PublicOpenApiPath::try_new("GET", "/health").expect("valid")];
        let app: Router = scalar_audited_docs_router(
            "/docs",
            "/openapi.json",
            &doc,
            &OpenApiAuditPolicy::strict(),
            &allowlist,
            matching_cfg,
        )
        .expect("audited scalar docs router must mount when compliant");

        let docs_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/docs")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(docs_resp.status(), StatusCode::OK);

        let spec_resp = app
            .oneshot(
                Request::builder()
                    .uri("/openapi.json")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("oneshot");
        assert_eq!(spec_resp.status(), StatusCode::OK);
    }
}

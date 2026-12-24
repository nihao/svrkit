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
        let public = [PublicOpenApiPath::new("GET", "/health").expect("valid")];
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
}

#[cfg(feature = "scalar")]
mod scalar_tests {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt as _;
    use serde_json::json;
    use svrkit_openapi::{
        ScalarConfig, ScalarConfigError, render_scalar_html, scalar_docs_router, scalar_ui_router,
    };
    use tower::ServiceExt as _;

    #[test]
    fn scalar_config_validation_and_xss_escaping() {
        assert!(matches!(
            ScalarConfig::new("   "),
            Err(ScalarConfigError::InvalidSetting {
                field: "spec_url",
                ..
            })
        ));
        assert!(matches!(
            ScalarConfig::new("/openapi.json")
                .expect("valid")
                .with_configuration(json!(["not-an-object"])),
            Err(ScalarConfigError::CustomConfigNotObject)
        ));

        let config = ScalarConfig::new("/openapi.json")
            .expect("valid")
            .with_title("Docs <script>alert(1)</script>")
            .with_theme("moon")
            .with_configuration(json!({ "customCss": "</script><img src=x>" }))
            .expect("valid config");

        let html = render_scalar_html(&config).expect("render");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("</script><img"));
        assert!(html.contains(r#"<\/script><img"#));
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

        let config = ScalarConfig::new("/openapi.json")
            .expect("valid")
            .with_title("Scalar Demo");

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
                    ScalarConfig::new("/openapi.json").expect("valid"),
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
        let docs_body = docs_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let docs_str = String::from_utf8(docs_body.to_vec()).expect("utf8");
        assert!(docs_str.contains("Scalar Demo"));
        assert!(docs_str.contains("/openapi.json"));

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
}

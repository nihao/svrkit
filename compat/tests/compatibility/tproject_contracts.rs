#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
//! Compatibility contracts for `tproject` through the root `svrkit` facade.
//!
//! Submodules are grouped by `#[cfg(feature = ...)]` at module entry so `--no-default-features`,
//! any single feature, default features, and `--all-features` all compile cleanly.

#[cfg(feature = "http")]
use svrkit::http::{ProblemAlias, ProblemPolicy};

#[cfg(feature = "http")]
const TPROJECT_CSRF_DENIED_TITLE: &str = "变更请求缺少可信来源或有效 CSRF 证明";

#[cfg(feature = "http")]
const TPROJECT_PROBLEM_ALIASES: &[ProblemAlias] = &[
    ProblemAlias::new(
        "DUPLICATE_IDEMPOTENCY_KEY",
        "INVALID_IDEMPOTENCY_KEY",
        "Idempotency-Key 格式无效",
    ),
    ProblemAlias::new(
        "PRECONDITION_REQUIRED",
        "IF_MATCH_REQUIRED",
        "修改版本化资源必须提供 If-Match",
    ),
    ProblemAlias::new(
        "ORIGIN_NOT_ALLOWED",
        "CSRF_VALIDATION_FAILED",
        TPROJECT_CSRF_DENIED_TITLE,
    ),
    ProblemAlias::new(
        "CSRF_INVALID",
        "CSRF_VALIDATION_FAILED",
        TPROJECT_CSRF_DENIED_TITLE,
    ),
];

/// Single shared `tproject` Problem profile used across core and HTTP compatibility contracts.
#[cfg(feature = "http")]
fn tproject_problem_policy() -> ProblemPolicy {
    ProblemPolicy::new("urn:bytron:problem:")
        .with_include_request_id(true)
        .with_legacy_error_mirror(false)
        .with_fallback_5xx_title("服务暂时无法完成请求")
        .with_aliases(TPROJECT_PROBLEM_ALIASES)
}

/// Pure zero-Tokio, zero-HTTP `svrkit::core` contracts (runs even under `--no-default-features`).
mod core_contracts {
    use serde_json::json;
    use svrkit::core::{
        ApplicationError, ClassifyRetry as _, DigestBindingOutcome, ErrorKind, IdempotencyKey,
        IdempotencyKeyError, IdempotencyPolicy, IdempotencyScope, RetryClass,
        compute_payload_sha256_bytes, evaluate_digest_binding,
    };

    #[test]
    fn tproject_core_required_160_safe_key_scope_and_digest_binding() {
        let policy = IdempotencyPolicy::REQUIRED_160_SAFE;

        let missing_err = policy
            .parse_optional_key(None)
            .expect_err("required key missing");
        assert_eq!(missing_err, IdempotencyKeyError::Missing);
        let missing_app = ApplicationError::from(missing_err);
        assert_eq!(missing_app.kind(), ErrorKind::BadRequest);
        assert_eq!(missing_app.code(), "IDEMPOTENCY_KEY_REQUIRED");

        let safe_prefix = "cmd:2026/01_v2.ok-";
        let exact_160 = format!("{safe_prefix}{}", "a".repeat(160 - safe_prefix.len()));
        assert_eq!(exact_160.len(), 160);
        assert_eq!(
            policy
                .parse_optional_key(Some(&exact_160))
                .expect("160 safe ok")
                .map(IdempotencyKey::into_inner),
            Some(exact_160)
        );

        for bad in [
            "",
            "   ",
            "has space",
            "bad@char",
            "bad?query",
            &"x".repeat(161),
        ] {
            let app = ApplicationError::from(
                policy
                    .parse_optional_key(Some(bad))
                    .expect_err("unsafe/overlong key must fail"),
            );
            assert_eq!(app.kind(), ErrorKind::BadRequest);
            assert_eq!(app.code(), "INVALID_IDEMPOTENCY_KEY");
        }

        assert_eq!(IdempotencyScope::GLOBAL.scope_kind(), "GLOBAL");
        assert_eq!(IdempotencyScope::GLOBAL.scope_key(), "");
        let scoped = IdempotencyScope::new("CONSOLIDATION_UNIT", "cu-0001").expect("valid scope");
        assert_eq!(scoped.scope_kind(), "CONSOLIDATION_UNIT");
        assert_eq!(scoped.scope_key(), "cu-0001");
        assert!(IdempotencyScope::new("GLOBAL", "non-empty").is_err());

        let digest = compute_payload_sha256_bytes(&json!({ "entity": "e-01" })).expect("digest 1");
        let other_digest =
            compute_payload_sha256_bytes(&json!({ "entity": "e-02" })).expect("digest 2");

        assert_eq!(
            evaluate_digest_binding("entity_create", &digest, "entity_create", &digest)
                .expect("matching digest binding"),
            DigestBindingOutcome::Matched
        );
        assert_eq!(
            evaluate_digest_binding("entity_create", &digest, "entity_create", &other_digest)
                .expect("digest mismatch"),
            DigestBindingOutcome::Mismatch
        );
        assert_eq!(
            evaluate_digest_binding("entity_create", &digest, "entity_update", &digest)
                .expect("operation mismatch"),
            DigestBindingOutcome::Mismatch
        );

        let corrupt_fact =
            evaluate_digest_binding("entity_create", &digest, "entity_create", &[0_u8; 16])
                .expect_err("short stored digest");
        assert_eq!(corrupt_fact.retry_class(), RetryClass::Permanent);
        let corrupt_app = ApplicationError::from(corrupt_fact);
        assert!(corrupt_app.is_corrupt_fact());
        assert_eq!(corrupt_app.kind(), ErrorKind::Internal);
    }
}

/// Zero-Tokio HTTP protocol (`svrkit::http`) Problem Details and digest-binding projection contracts.
#[cfg(feature = "http")]
mod problem_and_idempotency_core {
    use serde_json::{Value, json};
    use svrkit::core::{
        ApplicationError, DataIntegrityError, DigestBindingOutcome, IdempotencyKey,
        IdempotencyKeyError, IdempotencyPolicy, IdempotencyScope, compute_payload_sha256_bytes,
        evaluate_digest_binding,
    };
    use svrkit::http::{
        IdempotencyMismatchPolicy, ProblemRenderOptions, TraceIds, render_problem,
        render_problem_with_options, status_code,
    };

    use super::tproject_problem_policy;

    #[test]
    fn tproject_problem_no_mirror_request_id_precedence_and_single_error_type_override() {
        let policy = tproject_problem_policy();

        let ext_trace = TraceIds::new("01900000-0000-7000-8000-000000000001")
            .with_external_request_id("req-ext-1234");
        let err = ApplicationError::conflict("VERSION_CONFLICT", "Version mismatch");
        let body: Value =
            serde_json::to_value(render_problem(&err, &ext_trace, &policy)).expect("serialize");
        assert_eq!(
            body,
            json!({
                "type": "urn:bytron:problem:version_conflict",
                "title": "Version mismatch",
                "status": 409,
                "code": "VERSION_CONFLICT",
                "correlationId": "01900000-0000-7000-8000-000000000001",
                "requestId": "req-ext-1234",
            })
        );
        assert!(body.get("error").is_none());

        let explicit_trace = TraceIds::new("corr-002")
            .with_external_request_id("req-ext-ignored")
            .with_explicit_request_id("req-explicit-override");
        let doc_explicit = render_problem(&err, &explicit_trace, &policy);
        assert_eq!(
            doc_explicit.request_id.as_deref(),
            Some("req-explicit-override")
        );
        assert!(doc_explicit.error.is_none());

        let bare_trace = TraceIds::new("corr-bare-003");
        assert_eq!(render_problem(&err, &bare_trace, &policy).request_id, None);

        let err_with_req_id = ApplicationError::unauthenticated("UNAUTHENTICATED", "Auth required");
        let doc_fallback = render_problem_with_options(
            &err_with_req_id,
            &bare_trace,
            &policy,
            &ProblemRenderOptions::new()
                .with_request_id_fallback(true)
                .with_problem_type("about:blank"),
        );
        assert_eq!(doc_fallback.problem_type, "about:blank");
        assert_eq!(doc_fallback.request_id.as_deref(), Some("corr-bare-003"));
        assert!(doc_fallback.error.is_none());

        let custom_4xx = ApplicationError::forbidden("FORBIDDEN_RESOURCE", "Access denied");
        assert_eq!(
            render_problem_with_options(
                &custom_4xx,
                &bare_trace,
                &policy,
                &ProblemRenderOptions::new()
                    .with_problem_type("urn:bytron:problem:custom_override"),
            )
            .problem_type,
            "urn:bytron:problem:custom_override"
        );

        let custom_5xx = ApplicationError::internal("DB_DOWN", "raw pg failure");
        let doc_5xx = render_problem_with_options(
            &custom_5xx,
            &bare_trace,
            &policy,
            &ProblemRenderOptions::new().with_problem_type("urn:bytron:problem:leaked_type"),
        );
        assert_eq!(doc_5xx.problem_type, "urn:bytron:problem:internal_error");
        assert_eq!(doc_5xx.title, "服务暂时无法完成请求");
        assert!(doc_5xx.error.is_none());

        let corrupt = ApplicationError::corrupt_fact(DataIntegrityError::new(
            "idempotency_receipts",
            "command_digest",
            "bad length",
        ));
        let doc_corrupt = render_problem(&corrupt, &bare_trace, &policy);
        assert_eq!(doc_corrupt.problem_type, "urn:bytron:problem:corrupt_fact");
        assert_eq!(doc_corrupt.code, "corrupt_fact");
        assert!(doc_corrupt.error.is_none());
    }

    #[test]
    fn tproject_required_160_safe_key_and_digest_binding_model() {
        let policy = IdempotencyPolicy::REQUIRED_160_SAFE;

        // Missing required key maps to `400 IDEMPOTENCY_KEY_REQUIRED` matching `tproject`.
        let missing_err = policy
            .parse_optional_key(None)
            .expect_err("required key missing");
        assert_eq!(missing_err, IdempotencyKeyError::Missing);
        let missing_app = ApplicationError::from(missing_err);
        assert_eq!(status_code(&missing_app), 400);
        assert_eq!(missing_app.code(), "IDEMPOTENCY_KEY_REQUIRED");

        let safe_prefix = "cmd:2026/01_v2.ok-";
        let exact_160 = format!("{safe_prefix}{}", "a".repeat(160 - safe_prefix.len()));
        assert_eq!(exact_160.len(), 160);
        assert_eq!(
            policy
                .parse_optional_key(Some(&exact_160))
                .expect("160 safe ok")
                .map(IdempotencyKey::into_inner),
            Some(exact_160)
        );

        for bad in [
            "",
            "   ",
            "has space",
            "bad@char",
            "bad?query",
            &"x".repeat(161),
        ] {
            let app = ApplicationError::from(
                policy
                    .parse_optional_key(Some(bad))
                    .expect_err("unsafe/overlong key must fail"),
            );
            assert_eq!(status_code(&app), 400);
            assert_eq!(app.code(), "INVALID_IDEMPOTENCY_KEY");
        }

        assert_eq!(IdempotencyScope::GLOBAL.scope_kind(), "GLOBAL");
        assert_eq!(IdempotencyScope::GLOBAL.scope_key(), "");
        let scoped = IdempotencyScope::new("CONSOLIDATION_UNIT", "cu-0001").expect("valid scope");
        assert_eq!(scoped.scope_kind(), "CONSOLIDATION_UNIT");
        assert_eq!(scoped.scope_key(), "cu-0001");
        assert!(IdempotencyScope::new("GLOBAL", "non-empty").is_err());

        let digest = compute_payload_sha256_bytes(&json!({ "entity": "e-01" })).expect("digest 1");
        let other_digest =
            compute_payload_sha256_bytes(&json!({ "entity": "e-02" })).expect("digest 2");
        let matched = evaluate_digest_binding("entity_create", &digest, "entity_create", &digest)
            .expect("matching digest binding");
        assert_eq!(matched, DigestBindingOutcome::Matched);
        IdempotencyMismatchPolicy::Conflict409
            .resolve_digest_binding(matched)
            .expect("resolved match");

        let digest_mismatch =
            evaluate_digest_binding("entity_create", &digest, "entity_create", &other_digest)
                .expect("pure digest mismatch");
        assert_eq!(digest_mismatch, DigestBindingOutcome::Mismatch);
        let conflict = IdempotencyMismatchPolicy::Conflict409
            .resolve_digest_binding(digest_mismatch)
            .expect_err("409 conflict");
        assert_eq!(status_code(&conflict), 409);
        assert_eq!(conflict.code(), "IDEMPOTENCY_KEY_REUSED");

        let op_mismatch =
            evaluate_digest_binding("entity_create", &digest, "entity_update", &digest)
                .expect("pure operation mismatch");
        assert_eq!(op_mismatch, DigestBindingOutcome::Mismatch);
        let op_conflict = IdempotencyMismatchPolicy::Conflict409
            .resolve_digest_binding(op_mismatch)
            .expect_err("operation mismatch");
        assert_eq!(status_code(&op_conflict), 409);
        assert_eq!(op_conflict.code(), "IDEMPOTENCY_KEY_REUSED");

        let corrupt_fact =
            evaluate_digest_binding("entity_create", &digest, "entity_create", &[0_u8; 16])
                .expect_err("short stored digest");
        let corrupt_digest = ApplicationError::from(corrupt_fact);
        assert!(corrupt_digest.is_corrupt_fact());
        assert_eq!(status_code(&corrupt_digest), 500);
    }
}

/// Independent golden vectors for `tproject` `tplatform:web:csrf:v1` SHA-256 CSRF derivation.
#[cfg(feature = "auth")]
mod csrf_golden_contracts {
    use svrkit::auth::{CsrfError, CsrfPolicy, derive_csrf_token, verify_csrf_token};

    const WEB_CSRF_DOMAIN: &str = "tplatform:web:csrf:v1";

    // Independently computed via Python stdlib `hashlib.sha256` + `base64.urlsafe_b64encode`.
    const COOKIE_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const CSRF_GOLDEN_A: &str = "flvfW-6BmPVPyR4ND4JKVctXecdpcvW8ur-YmZSxoBU";

    const COOKIE_B: &str = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFG";
    const CSRF_GOLDEN_B: &str = "dUo3x8cfb38_sp5x6EKVFt0-iqXu2YKMWtWqvvxzzM4";

    #[test]
    fn tproject_web_csrf_independent_golden_vectors() {
        let policy = CsrfPolicy::sha256_domain(WEB_CSRF_DOMAIN).expect("valid csrf policy");

        assert_eq!(
            derive_csrf_token(&policy, COOKIE_A).expect("derive A"),
            CSRF_GOLDEN_A
        );
        assert_eq!(
            derive_csrf_token(&policy, COOKIE_B).expect("derive B"),
            CSRF_GOLDEN_B
        );
        verify_csrf_token(&policy, COOKIE_A, CSRF_GOLDEN_A).expect("verify A");
        verify_csrf_token(&policy, COOKIE_B, CSRF_GOLDEN_B).expect("verify B");

        assert_eq!(
            verify_csrf_token(&policy, COOKIE_A, CSRF_GOLDEN_B),
            Err(CsrfError::InvalidToken)
        );
        assert_eq!(
            verify_csrf_token(&policy, "too-short", CSRF_GOLDEN_A),
            Err(CsrfError::InvalidSessionBinding)
        );
    }
}

/// HTTP end-to-end `tproject` contracts via `TestContext` / `TestClient`.
#[cfg(feature = "testing")]
mod http_contracts {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Json;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, Method, StatusCode, header};
    use axum::response::IntoResponse as _;
    use axum::routing::{get, post, put};
    use serde_json::{Value, json};
    use svrkit::axum::headers::HEADER_IDEMPOTENCY_KEY;
    use svrkit::axum::observation::{CorrelationIdStrategy, ObservedContext};
    use svrkit::axum::request::{
        IfMatchVersion, IfMatchVersionAllowZero, PreconditionHeaders, RequiredIdempotencyKey,
    };
    use svrkit::axum::response::{
        ApiError, ReplyWithEtag, conditional_cookie_response, conditional_immutable_response,
    };
    use svrkit::core::{ApplicationError, IdempotencyPolicy};
    use svrkit::http::{ProblemPolicy, TraceIds};
    use svrkit::testing::TestContext;

    use super::tproject_problem_policy;

    #[tokio::test]
    async fn tproject_http_problem_request_id_and_single_error_type_end_to_end() {
        let ctx = TestContext::new(1_760_000_000_000);
        let obs = ctx
            .observation_config()
            .with_strategy(CorrelationIdStrategy::RequestIdUuidOrV7);

        let host = ctx.build_stateless_app(|_, app| {
            app.with_observation(obs)
                .with_problem_policy(tproject_problem_policy())
                .route(
                    "/plain-conflict",
                    get(|| async {
                        Err::<(), ApiError>(ApiError::new(ApplicationError::conflict(
                            "DUPLICATE_CODE",
                            "Code already exists",
                        )))
                    }),
                )
                .route(
                    "/about-blank",
                    get(|| async {
                        Err::<(), ApiError>(
                            ApiError::new(ApplicationError::unauthenticated(
                                "UNAUTHENTICATED",
                                "Auth required",
                            ))
                            .with_request_id_fallback(true)
                            .with_problem_type("about:blank"),
                        )
                    }),
                )
                .route(
                    "/explicit-req-id",
                    get(
                        |axum::Extension(obs_ctx): axum::Extension<ObservedContext>| async move {
                            let trace = TraceIds::new(obs_ctx.correlation_id)
                                .with_explicit_request_id("explicit-req-999");
                            Err::<(), ApiError>(
                                ApiError::new(ApplicationError::forbidden(
                                    "ACCESS_DENIED",
                                    "Denied",
                                ))
                                .with_trace_ids(trace),
                            )
                        },
                    ),
                )
        });

        let ext_uuid = "01900000-0000-7000-8000-ABCDEFABCDEF";
        let r_ext = host
            .get("/plain-conflict")
            .request_id(ext_uuid)
            .send()
            .await;
        r_ext.assert_status(StatusCode::CONFLICT);
        let j_ext: Value = r_ext.json().expect("json");
        assert_eq!(j_ext["type"], "urn:bytron:problem:duplicate_code");
        assert_eq!(j_ext["correlationId"], ext_uuid.to_ascii_lowercase());
        assert_eq!(j_ext["requestId"], ext_uuid);
        assert!(j_ext.get("error").is_none());

        let j_bare: Value = host
            .get("/plain-conflict")
            .send()
            .await
            .json()
            .expect("json");
        assert!(j_bare.get("requestId").is_none());
        assert!(j_bare.get("error").is_none());

        let r_blank = host.get("/about-blank").send().await;
        r_blank.assert_status(StatusCode::UNAUTHORIZED);
        let j_blank: Value = r_blank.json().expect("json");
        assert_eq!(j_blank["type"], "about:blank");
        assert_eq!(j_blank["requestId"], j_blank["correlationId"]);

        let r_exp = host
            .get("/explicit-req-id")
            .request_id("ignored-external-id")
            .send()
            .await;
        r_exp.assert_status(StatusCode::FORBIDDEN);
        assert_eq!(
            r_exp.json::<Value>().expect("json")["requestId"],
            "explicit-req-999"
        );
    }

    #[tokio::test]
    async fn tproject_http_if_match_alias_and_conditional_cookie_and_immutable_responses() {
        let cookie_loads = Arc::new(AtomicUsize::new(0));
        let immutable_loads = Arc::new(AtomicUsize::new(0));

        let build_host = |policy: ProblemPolicy,
                          cookie_loads: Arc<AtomicUsize>,
                          immutable_loads: Arc<AtomicUsize>| {
            let ctx = TestContext::new(1_760_000_000_000);
            ctx.build_stateless_app(|_, app| {
                let cookie_handler = move |method: Method, headers: HeaderMap| {
                    let loads = Arc::clone(&cookie_loads);
                    async move {
                        conditional_cookie_response(
                            &method,
                            &headers,
                            "\"sha256:deadbeef\"",
                            "application/octet-stream",
                            12,
                            || async move {
                                loads.fetch_add(1, Ordering::SeqCst);
                                Ok::<Bytes, ApiError>(Bytes::from_static(b"hello-bytron"))
                            },
                        )
                        .await
                    }
                };
                let immutable_handler = move |method: Method, headers: HeaderMap| {
                    let loads = Arc::clone(&immutable_loads);
                    async move {
                        conditional_immutable_response(
                            &method,
                            &headers,
                            "\"sha256:deadbeef\"",
                            "application/octet-stream",
                            Some(12),
                            None,
                            || async move {
                                loads.fetch_add(1, Ordering::SeqCst);
                                Ok::<Bytes, ApiError>(Bytes::from_static(b"hello-bytron"))
                            },
                        )
                        .await
                    }
                };

                app.with_problem_policy(policy)
                    .route(
                        "/entities/strict",
                        put(|IfMatchVersion(v): IfMatchVersion| async move {
                            if v != 3 {
                                return Err(ApiError::new(ApplicationError::precondition_failed(
                                    "ETAG_MISMATCH",
                                    "Stale version",
                                )));
                            }
                            Ok(Json(json!({ "version": v })))
                        }),
                    )
                    .route(
                        "/entities/allow-zero",
                        put(
                            |IfMatchVersionAllowZero(v): IfMatchVersionAllowZero| async move {
                                Json(json!({ "version": v }))
                            },
                        ),
                    )
                    .route(
                        "/entities/list",
                        put(|pre: PreconditionHeaders| async move {
                            pre.require_if_match(Some("\"v2\""))?;
                            Ok::<_, ApiError>(Json(json!({ "matched": true })))
                        }),
                    )
                    .route(
                        "/blobs/cookie",
                        get(cookie_handler.clone())
                            .head(cookie_handler.clone())
                            .put(cookie_handler),
                    )
                    .route(
                        "/blobs/immutable",
                        get(immutable_handler.clone())
                            .head(immutable_handler.clone())
                            .put(immutable_handler),
                    )
            })
        };

        let host = build_host(
            tproject_problem_policy(),
            Arc::clone(&cookie_loads),
            Arc::clone(&immutable_loads),
        );
        let default_host = build_host(
            ProblemPolicy::new("urn:bytron:problem:"),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );

        // Missing If-Match: default -> `428 PRECONDITION_REQUIRED`; tproject alias -> `428 IF_MATCH_REQUIRED`.
        default_host
            .put("/entities/strict")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_REQUIRED, "PRECONDITION_REQUIRED");
        let missing_doc = host
            .put("/entities/strict")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_REQUIRED, "IF_MATCH_REQUIRED");
        assert_eq!(missing_doc.title, "修改版本化资源必须提供 If-Match");
        assert_eq!(
            missing_doc.problem_type,
            "urn:bytron:problem:if_match_required"
        );

        host.put("/entities/strict")
            .if_match("\"v0\"")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "INVALID_IF_MATCH");
        host.put("/entities/strict")
            .if_match("W/\"v3\"")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "INVALID_IF_MATCH");
        host.put("/entities/strict")
            .if_match_version(2)
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "ETAG_MISMATCH");
        let ok_strict = host
            .put("/entities/strict")
            .if_match_version(3)
            .send()
            .await;
        ok_strict.assert_status(StatusCode::OK);
        assert_eq!(ok_strict.json::<Value>().expect("json")["version"], 3);

        let ok_zero = host
            .put("/entities/allow-zero")
            .if_match("\"v0\"")
            .send()
            .await;
        ok_zero.assert_status(StatusCode::OK);
        assert_eq!(ok_zero.json::<Value>().expect("json")["version"], 0);

        // PreconditionHeaders list with quoted comma, empty comma members, `*`, and weak tag rejection.
        host.put("/entities/list")
            .if_match("\"a,b\", , \"v2\", ")
            .send()
            .await
            .assert_status(StatusCode::OK);
        host.put("/entities/list")
            .if_match("*")
            .send()
            .await
            .assert_status(StatusCode::OK);
        host.put("/entities/list")
            .if_match("W/\"v2\"")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED");

        // `conditional_cookie_response`: empty comma members, `Vary: Cookie`, `private, no-cache`,
        // exact `Content-Length: 12` on `304` & `HEAD` without invoking `load_body`.
        let r_cookie_304 = host
            .get("/blobs/cookie")
            .if_none_match("\"other\", , W/\"sha256:deadbeef\", ")
            .send()
            .await;
        r_cookie_304.assert_status(StatusCode::NOT_MODIFIED);
        assert_eq!(r_cookie_304.header_str("etag"), Some("\"sha256:deadbeef\""));
        assert_eq!(r_cookie_304.header_str("vary"), Some("Cookie"));
        assert_eq!(
            r_cookie_304.header_str("cache-control"),
            Some("private, no-cache")
        );
        assert_eq!(r_cookie_304.header_str("content-length"), Some("12"));
        assert!(r_cookie_304.bytes().is_empty());
        assert_eq!(cookie_loads.load(Ordering::SeqCst), 0);

        let r_cookie_head = host.head("/blobs/cookie").send().await;
        r_cookie_head.assert_status(StatusCode::OK);
        assert_eq!(r_cookie_head.header_str("vary"), Some("Cookie"));
        assert_eq!(
            r_cookie_head.header_str("cache-control"),
            Some("private, no-cache")
        );
        assert_eq!(r_cookie_head.header_str("content-length"), Some("12"));
        assert!(r_cookie_head.bytes().is_empty());
        assert_eq!(cookie_loads.load(Ordering::SeqCst), 0);

        host.put("/blobs/cookie")
            .if_none_match("\"sha256:deadbeef\"")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED");
        host.put("/blobs/cookie")
            .if_none_match("*")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "PRECONDITION_FAILED");
        assert_eq!(cookie_loads.load(Ordering::SeqCst), 0);

        let r_cookie_200 = host
            .get("/blobs/cookie")
            .if_none_match("\"sha256:00000000\"")
            .send()
            .await;
        r_cookie_200.assert_status(StatusCode::OK);
        assert_eq!(r_cookie_200.header_str("vary"), Some("Cookie"));
        assert_eq!(
            r_cookie_200.header_str("cache-control"),
            Some("private, no-cache")
        );
        assert_eq!(r_cookie_200.bytes().as_ref(), b"hello-bytron");
        assert_eq!(cookie_loads.load(Ordering::SeqCst), 1);

        // `conditional_immutable_response` (public immutable variant) retains 304/HEAD/200 behavior.
        let r_imm_304 = host
            .head("/blobs/immutable")
            .if_none_match("\"sha256:deadbeef\"")
            .send()
            .await;
        r_imm_304.assert_status(StatusCode::NOT_MODIFIED);
        assert_eq!(immutable_loads.load(Ordering::SeqCst), 0);
        let r_imm_200 = host.get("/blobs/immutable").send().await;
        r_imm_200.assert_status(StatusCode::OK);
        assert_eq!(immutable_loads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tproject_http_405_method_not_allowed_preserves_allow_header() {
        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx.build_stateless_app(|_, app| {
            app.with_problem_policy(tproject_problem_policy()).route(
                "/rest/v1/items",
                get(|| async { Json(json!({ "items": [] })) })
                    .post(|| async { (StatusCode::CREATED, Json(json!({ "id": "i-1" }))) }),
            )
        });

        let r405 = host.delete("/rest/v1/items").send().await;
        let doc = r405.assert_problem(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED");
        assert_eq!(doc.problem_type, "urn:bytron:problem:method_not_allowed");
        assert!(doc.error.is_none());
        assert!(r405.header_str("x-correlation-id").is_some());

        let allow = r405
            .header_str(header::ALLOW.as_str())
            .expect("405 must preserve Allow");
        let methods: Vec<&str> = allow.split(',').map(str::trim).collect();
        assert!(methods.contains(&"GET"));
        assert!(methods.contains(&"HEAD"));
        assert!(methods.contains(&"POST"));
        assert!(!methods.contains(&"DELETE"));
    }

    #[tokio::test]
    async fn tproject_http_reply_with_etag_create_and_replay() {
        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx.build_stateless_app(|_, app| {
            app.with_problem_policy(tproject_problem_policy())
                .route(
                    "/entities/create",
                    post(|| async {
                        ReplyWithEtag::created_version(json!({ "id": "ent-01" }), 1)
                            .with_location("/rest/v1/entities/ent-01")
                            .with_idempotency_replayed(false)
                            .into_response()
                    }),
                )
                .route(
                    "/entities/replay",
                    post(|| async {
                        ReplyWithEtag::ok_version(json!({ "id": "ent-01" }), 1)
                            .with_location("/rest/v1/entities/ent-01")
                            .with_idempotency_replayed(true)
                            .into_response()
                    }),
                )
        });

        let created = host.post("/entities/create").send().await;
        created.assert_status(StatusCode::CREATED);
        assert_eq!(created.header_str("etag"), Some("\"v1\""));
        assert_eq!(
            created.header_str("location"),
            Some("/rest/v1/entities/ent-01")
        );
        assert_eq!(created.header_str("cache-control"), Some("no-store"));
        assert!(!created.is_idempotency_replayed());

        let replayed = host.post("/entities/replay").send().await;
        replayed.assert_status(StatusCode::OK);
        assert_eq!(replayed.header_str("etag"), Some("\"v1\""));
        assert_eq!(
            replayed.header_str("location"),
            Some("/rest/v1/entities/ent-01")
        );
        assert_eq!(replayed.header_str("cache-control"), Some("no-store"));
        assert!(replayed.is_idempotency_replayed());
    }

    #[tokio::test]
    async fn tproject_http_required_160_safe_idempotency_header_ows_missing_and_duplicate_alias() {
        let build_host = |policy: ProblemPolicy| {
            let ctx = TestContext::new(1_760_000_000_000);
            ctx.build_stateless_app(|_, app| {
                app.with_problem_policy(policy)
                    .with_idempotency_policy(IdempotencyPolicy::REQUIRED_160_SAFE)
                    .route(
                        "/commands",
                        post(
                            |RequiredIdempotencyKey(key): RequiredIdempotencyKey| async move {
                                Json(json!({ "key": key.into_inner() }))
                            },
                        ),
                    )
            })
        };

        let host = build_host(tproject_problem_policy());
        let default_host = build_host(ProblemPolicy::new("urn:bytron:problem:"));

        // Missing required header -> `400 IDEMPOTENCY_KEY_REQUIRED`.
        let doc_missing = host
            .post("/commands")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "IDEMPOTENCY_KEY_REQUIRED");
        assert_eq!(
            doc_missing.problem_type,
            "urn:bytron:problem:idempotency_key_required"
        );
        assert!(doc_missing.error.is_none());

        // Exact 160-byte safe key succeeds, including surrounding HTTP OWS trimming.
        let valid_160 = format!("cmd:2026/01_v2.ok-{}", "z".repeat(142));
        assert_eq!(valid_160.len(), 160);
        let ok = host
            .post("/commands")
            .idempotency_key(&format!(" \t{valid_160} "))
            .send()
            .await;
        ok.assert_status(StatusCode::OK);
        assert_eq!(ok.json::<Value>().expect("json")["key"], valid_160);

        for bad in ["", "   ", "bad key", "bad@key", &"z".repeat(161)] {
            host.post("/commands")
                .idempotency_key(bad)
                .send()
                .await
                .assert_problem(StatusCode::BAD_REQUEST, "INVALID_IDEMPOTENCY_KEY");
        }

        // Duplicate header: default -> `DUPLICATE_IDEMPOTENCY_KEY`; tproject alias -> `INVALID_IDEMPOTENCY_KEY`.
        default_host
            .post("/commands")
            .append_header(HEADER_IDEMPOTENCY_KEY, "key-1")
            .append_header(HEADER_IDEMPOTENCY_KEY, "key-2")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "DUPLICATE_IDEMPOTENCY_KEY");

        let dup_doc = host
            .post("/commands")
            .append_header(HEADER_IDEMPOTENCY_KEY, "key-1")
            .append_header(HEADER_IDEMPOTENCY_KEY, "key-2")
            .send()
            .await
            .assert_problem(StatusCode::BAD_REQUEST, "INVALID_IDEMPOTENCY_KEY");
        assert_eq!(dup_doc.title, "Idempotency-Key 格式无效");
    }
}

/// `__Host-` Cookie + Origin + CSRF + dual-credential conflict end-to-end contracts.
#[cfg(all(feature = "testing", feature = "auth"))]
mod http_csrf_contracts {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::response::IntoResponse as _;
    use axum::routing::{get, post};
    use serde_json::json;
    use svrkit::auth::CsrfPolicy;
    use svrkit::axum::security::{
        CsrfEnforcementMode, CsrfOriginGuardConfig, DEFAULT_CSRF_HEADER, SecurityAuditEvent,
        SecurityAuditKind, SecurityAuditSink, clear_host_cookie_header, set_host_cookie_header,
        with_csrf_origin_guard,
    };
    use svrkit::http::{HostCookieAttributes, OriginTlsPolicy, ProblemPolicy};
    use svrkit::testing::TestContext;

    use super::{TPROJECT_CSRF_DENIED_TITLE, tproject_problem_policy};

    const SESSION_COOKIE_NAME: &str = "__Host-tplatform_web";
    const ALLOWED_ORIGIN: &str = "https://app.bytron.test";
    const SYNTHETIC_COOKIE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const GOLDEN_CSRF_TOKEN: &str = "flvfW-6BmPVPyR4ND4JKVctXecdpcvW8ur-YmZSxoBU";

    struct RecordingAuditSink(Mutex<Vec<SecurityAuditEvent>>);

    impl SecurityAuditSink for RecordingAuditSink {
        fn record(&self, event: &SecurityAuditEvent) {
            self.0.lock().expect("lock").push(event.clone());
        }
    }

    fn build_csrf_host(
        policy: ProblemPolicy,
        audit: Arc<RecordingAuditSink>,
    ) -> svrkit::testing::TestClient {
        let csrf_policy = CsrfPolicy::sha256_domain("tplatform:web:csrf:v1").expect("csrf policy");
        let strict_guard = CsrfOriginGuardConfig::new(
            &[ALLOWED_ORIGIN],
            OriginTlsPolicy::RequireHttps,
            SESSION_COOKIE_NAME,
            csrf_policy.clone(),
        )
        .expect("strict guard")
        .with_mode(CsrfEnforcementMode::AlwaysRequireSessionCookie)
        .with_audit_sink(Arc::clone(&audit) as Arc<dyn SecurityAuditSink>);

        let dual_guard = CsrfOriginGuardConfig::new(
            &[ALLOWED_ORIGIN],
            OriginTlsPolicy::RequireHttps,
            SESSION_COOKIE_NAME,
            csrf_policy,
        )
        .expect("dual guard")
        .with_mode(CsrfEnforcementMode::WhenSessionCookiePresent)
        .with_audit_sink(audit as Arc<dyn SecurityAuditSink>);

        let ctx = TestContext::new(1_760_000_000_000).with_cookies();
        ctx.build_stateless_app(|_, app| {
            let strict_routes = with_csrf_origin_guard(
                axum::Router::new()
                    .route("/web/me", get(|| async { Json(json!({ "ok": true })) }))
                    .route(
                        "/web/action",
                        post(|| async { Json(json!({ "applied": true })) }),
                    ),
                strict_guard,
            );
            let dual_routes = with_csrf_origin_guard(
                axum::Router::new().route(
                    "/api/dual",
                    post(|| async { Json(json!({ "dual": true })) }),
                ),
                dual_guard,
            );

            app.with_problem_policy(policy)
                .route(
                    "/web/login",
                    post(|| async {
                        let set_cookie = set_host_cookie_header(
                            SESSION_COOKIE_NAME,
                            SYNTHETIC_COOKIE,
                            &HostCookieAttributes::default().with_max_age_secs(3600),
                        )
                        .expect("valid __Host- cookie");
                        let mut resp = Json(json!({ "loggedIn": true })).into_response();
                        resp.headers_mut().insert(header::SET_COOKIE, set_cookie);
                        resp
                    }),
                )
                .route(
                    "/web/logout",
                    post(|| async {
                        let clear_cookie = clear_host_cookie_header(
                            SESSION_COOKIE_NAME,
                            &HostCookieAttributes::default(),
                        )
                        .expect("clear cookie");
                        let mut resp = StatusCode::NO_CONTENT.into_response();
                        resp.headers_mut().insert(header::SET_COOKIE, clear_cookie);
                        resp
                    }),
                )
                .merge_stateless(strict_routes)
                .merge_stateless(dual_routes)
        })
    }

    #[tokio::test]
    async fn tproject_http_host_cookie_origin_csrf_default_vs_alias_and_conflict() {
        // Framework default splits Origin (`ORIGIN_NOT_ALLOWED`) vs CSRF (`CSRF_INVALID`).
        let default_audit = Arc::new(RecordingAuditSink(Mutex::new(Vec::new())));
        let default_host =
            build_csrf_host(ProblemPolicy::new("urn:bytron:problem:"), default_audit);
        default_host
            .post("/web/login")
            .send()
            .await
            .assert_status(StatusCode::OK);
        default_host
            .post("/web/action")
            .origin("https://evil.example")
            .header(
                DEFAULT_CSRF_HEADER,
                HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
            )
            .send()
            .await
            .assert_problem(StatusCode::FORBIDDEN, "ORIGIN_NOT_ALLOWED");
        default_host
            .post("/web/action")
            .origin(ALLOWED_ORIGIN)
            .header(
                DEFAULT_CSRF_HEADER,
                HeaderValue::from_static("wrong-csrf-token-value-000000000000000000000"),
            )
            .send()
            .await
            .assert_problem(StatusCode::FORBIDDEN, "CSRF_INVALID");

        // Consumer `tproject` alias profile unifies Origin & CSRF failures to `CSRF_VALIDATION_FAILED`.
        let audit = Arc::new(RecordingAuditSink(Mutex::new(Vec::new())));
        let host = build_csrf_host(tproject_problem_policy(), Arc::clone(&audit));

        let login = host.post("/web/login").send().await;
        login.assert_status(StatusCode::OK);
        let raw_set_cookie = login
            .header_str(header::SET_COOKIE.as_str())
            .expect("set-cookie");
        assert!(raw_set_cookie.starts_with("__Host-tplatform_web="));
        assert!(raw_set_cookie.contains("Secure"));
        assert!(raw_set_cookie.contains("HttpOnly"));
        assert!(raw_set_cookie.contains("Path=/"));
        assert!(raw_set_cookie.contains("SameSite=Lax"));
        assert!(!raw_set_cookie.contains("Domain="));

        host.get("/web/me")
            .send()
            .await
            .assert_status(StatusCode::OK);
        host.post("/web/action")
            .origin(ALLOWED_ORIGIN)
            .header(
                DEFAULT_CSRF_HEADER,
                HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
            )
            .send()
            .await
            .assert_status(StatusCode::OK);

        for resp in [
            host.post("/web/action")
                .origin("https://evil.example")
                .header(
                    DEFAULT_CSRF_HEADER,
                    HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
                )
                .send()
                .await,
            host.post("/web/action")
                .header(
                    DEFAULT_CSRF_HEADER,
                    HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
                )
                .send()
                .await,
            host.post("/web/action")
                .origin(ALLOWED_ORIGIN)
                .header(
                    DEFAULT_CSRF_HEADER,
                    HeaderValue::from_static("wrong-csrf-token-value-000000000000000000000"),
                )
                .send()
                .await,
        ] {
            let doc = resp.assert_problem(StatusCode::FORBIDDEN, "CSRF_VALIDATION_FAILED");
            assert_eq!(doc.title, TPROJECT_CSRF_DENIED_TITLE);
            assert_eq!(
                doc.problem_type,
                "urn:bytron:problem:csrf_validation_failed"
            );
            assert_eq!(resp.header_str("cache-control"), Some("no-store"));
        }

        let conflict_get = host
            .get("/web/me")
            .bearer("synthetic-bearer-token")
            .send()
            .await;
        conflict_get.assert_problem(StatusCode::UNAUTHORIZED, "CONFLICTING_CREDENTIALS");
        assert_eq!(conflict_get.header_str("cache-control"), Some("no-store"));

        host.post("/web/action")
            .bearer("synthetic-bearer-token")
            .origin(ALLOWED_ORIGIN)
            .header(
                DEFAULT_CSRF_HEADER,
                HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
            )
            .send()
            .await
            .assert_problem(StatusCode::UNAUTHORIZED, "CONFLICTING_CREDENTIALS");

        host.post("/api/dual")
            .without_cookie_jar()
            .bearer("synthetic-bearer-token")
            .send()
            .await
            .assert_status(StatusCode::OK);
        host.post("/api/dual")
            .bearer("synthetic-bearer-token")
            .send()
            .await
            .assert_problem(StatusCode::UNAUTHORIZED, "CONFLICTING_CREDENTIALS");

        let logout = host.post("/web/logout").send().await;
        logout.assert_status(StatusCode::NO_CONTENT);
        assert!(
            logout
                .header_str(header::SET_COOKIE.as_str())
                .expect("clear cookie")
                .contains("Max-Age=0")
        );
        host.post("/web/action")
            .origin(ALLOWED_ORIGIN)
            .header(
                DEFAULT_CSRF_HEADER,
                HeaderValue::from_static(GOLDEN_CSRF_TOKEN),
            )
            .send()
            .await
            .assert_problem(StatusCode::UNAUTHORIZED, "UNAUTHENTICATED");

        let events = audit.0.lock().expect("lock").clone();
        assert!(
            events
                .iter()
                .any(|e| e.kind == SecurityAuditKind::OriginRejected)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == SecurityAuditKind::CsrfRejected)
        );
        assert!(
            events
                .iter()
                .any(|e| e.kind == SecurityAuditKind::ConflictingCredentials)
        );
        for ev in &events {
            assert!(!ev.detail.contains(SYNTHETIC_COOKIE));
            assert!(!ev.detail.contains(GOLDEN_CSRF_TOKEN));
        }
    }
}

/// PostgreSQL resource-ID + optional JSONB payload binding model contracts (live PG runs in `postgres`).
#[cfg(feature = "postgres")]
mod postgres_model_contracts {
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use svrkit::core::{
        ApplicationError, ClassifyRetry as _, DataIntegrityError, EpochMicros, ErrorKind,
        IdempotencyScope, RetryClass, compute_payload_sha256_bytes,
    };
    use svrkit::postgres::sqlx::types::Uuid;
    use svrkit::postgres::{
        DbPrivilegePolicy, IdempotencyReplay, IdempotencyRequest, NewIdempotencyReceipt,
        PgIdempotencyError, PgIdempotencyStore, TablePrivilegeRule, TablePrivileges,
        advisory_lock_resource_kind, canonical_batch_lock_keys, is_valid_resource_kind,
        is_valid_storage_idempotency_key,
    };

    #[test]
    fn tproject_pg_declarative_table_privilege_policy_supports_insert_update_tier() {
        let policy = DbPrivilegePolicy::new()
            .with_managed_schemas(["database", "erp"])
            .with_required_usage_schemas(["database", "erp"])
            .with_read_only_tables(["database._sqlx_migrations"])
            .with_append_only_tables(["database.idempotency_receipts"])
            .with_insert_update_tables(["erp.stateful_entities"])
            .with_table_rule("erp.status_cache", TablePrivileges::MUTABLE);
        policy.validate().expect("valid declarative policy");
        assert_eq!(
            policy.table_rules,
            vec![
                TablePrivilegeRule::new("erp.stateful_entities", TablePrivileges::INSERT_UPDATE),
                TablePrivilegeRule::new("erp.status_cache", TablePrivileges::MUTABLE),
            ]
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SyntheticCreateReceiptPayload {
        version: u64,
        location: String,
    }

    #[test]
    fn tproject_pg_idempotency_resource_id_and_optional_payload_binding_model() {
        let store = PgIdempotencyStore::default_database_table();
        let ddl = store.schema_ddl();
        assert!(ddl.contains("database.idempotency_receipts"));
        assert!(
            ddl.contains("PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key)")
        );
        assert!(ddl.contains("command_digest bytea NOT NULL"));
        assert!(ddl.contains("resource_id uuid NOT NULL"));
        assert!(ddl.contains("receipt_payload jsonb"));

        assert_eq!(
            advisory_lock_resource_kind(&IdempotencyScope::GLOBAL, "entity"),
            ""
        );
        let unit_scope =
            IdempotencyScope::new("CONSOLIDATION_UNIT", "cu-0001").expect("valid scope");
        assert_eq!(advisory_lock_resource_kind(&unit_scope, "entity"), "entity");

        let forward = canonical_batch_lock_keys(
            &unit_scope,
            &[("entity", "k-2"), ("entity", "k-1"), ("entity", "k-2")],
        );
        let reversed =
            canonical_batch_lock_keys(&unit_scope, &[("entity", "k-1"), ("entity", "k-2")]);
        assert_eq!(forward, reversed);
        assert_eq!(forward.len(), 2);

        assert!(is_valid_storage_idempotency_key(&"k".repeat(160)));
        assert!(!is_valid_storage_idempotency_key(&"k".repeat(161)));
        assert!(!is_valid_storage_idempotency_key("   "));
        assert!(is_valid_resource_kind(&"r".repeat(96)));
        assert!(!is_valid_resource_kind(&"r".repeat(97)));

        let resource_id = Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0042);
        let digest = compute_payload_sha256_bytes(&json!({ "code": "ENT-01" })).expect("digest");
        let without_payload = NewIdempotencyReceipt {
            request: IdempotencyRequest {
                idempotency_key: "cmd:ent:001",
                command_digest: digest,
                resource_kind: "entity",
            },
            resource_id,
            created_at: EpochMicros(1_760_000_000_000_000),
            receipt_payload: None,
        };
        assert!(without_payload.receipt_payload.is_none());

        let replay_with_payload = IdempotencyReplay {
            resource_id,
            receipt_payload: Some(json!({
                "version": 1,
                "location": "/rest/v1/entities/01900000-0000-7000-8000-000000000042"
            })),
        };
        let (decoded_id, decoded_payload): (Uuid, SyntheticCreateReceiptPayload) =
            replay_with_payload
                .decode_payload()
                .expect("decode typed payload");
        assert_eq!(decoded_id, resource_id);
        assert_eq!(decoded_payload.version, 1);

        let missing_raw = IdempotencyReplay {
            resource_id,
            receipt_payload: None,
        }
        .decode_payload::<SyntheticCreateReceiptPayload>()
        .expect_err("missing payload");
        assert_eq!(missing_raw.retry_class(), RetryClass::Permanent);
        let PgIdempotencyError::Corrupt(missing_fact) = missing_raw else {
            panic!("expected PgIdempotencyError::Corrupt for missing payload");
        };
        let missing_err = ApplicationError::from(missing_fact);
        assert!(missing_err.is_corrupt_fact());
        assert_eq!(missing_err.kind(), ErrorKind::Internal);
        assert_eq!(missing_err.retry_class(), RetryClass::Permanent);

        let conflict_raw = PgIdempotencyError::KeyConflict;
        assert_eq!(conflict_raw.retry_class(), RetryClass::Permanent);

        let corrupt_raw = PgIdempotencyError::Corrupt(DataIntegrityError::new(
            "idempotency_receipts",
            "command_digest",
            "unexpected length",
        ));
        assert_eq!(corrupt_raw.retry_class(), RetryClass::Permanent);
        let PgIdempotencyError::Corrupt(corrupt_fact) = corrupt_raw else {
            panic!("expected PgIdempotencyError::Corrupt");
        };
        let corrupt_err = ApplicationError::from(corrupt_fact);
        assert!(corrupt_err.is_corrupt_fact());
        assert_eq!(corrupt_err.kind(), ErrorKind::Internal);

        #[cfg(feature = "http")]
        {
            use svrkit::http::{IdempotencyMismatchPolicy, status_code};

            let conflict_err = IdempotencyMismatchPolicy::Conflict409.to_application_error();
            assert_eq!(status_code(&conflict_err), 409);
            assert_eq!(conflict_err.code(), "IDEMPOTENCY_KEY_REUSED");
            let key_conflict_app: ApplicationError = conflict_raw.into();
            assert_eq!(status_code(&key_conflict_app), 409);
            assert_eq!(status_code(&missing_err), 500);
            assert_eq!(status_code(&corrupt_err), 500);
        }
    }
}

/// OpenAPI 3.1 security inheritance, override, anonymous closure, and canonical JSON contracts.
#[cfg(feature = "openapi")]
mod openapi_contracts {
    use serde_json::{Value, json};
    use svrkit::openapi::{
        AnonymousAccessReason, OpenApiAuditPolicy, OpenApiHttpMethod, PublicOpenApiPath,
        SecurityAuditIssue, audit_openapi_31_with_policy, audit_security_closure,
        canonical_openapi_sha256, to_canonical_json,
    };

    fn base_tproject_openapi() -> Value {
        json!({
            "openapi": "3.1.0",
            "info": { "title": "Bytron Synthetic API", "version": "1.0.0" },
            "security": [
                { "sessionCookie": [] },
                { "bearerAuth": [] }
            ],
            "components": {
                "securitySchemes": {
                    "sessionCookie": {
                        "type": "apiKey",
                        "in": "cookie",
                        "name": "__Host-tplatform_web"
                    },
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer"
                    }
                },
                "schemas": {
                    "Entity": {
                        "type": "object",
                        "properties": { "id": { "type": "string" } },
                        "required": ["id"]
                    }
                }
            },
            "paths": {
                "/health-check": {
                    "get": {
                        "operationId": "healthCheck",
                        "security": [],
                        "responses": { "200": { "description": "ok" } }
                    }
                },
                "/rest/v1/entities": {
                    "get": {
                        "operationId": "listEntities",
                        "responses": {
                            "200": {
                                "description": "ok",
                                "content": {
                                    "application/json": {
                                        "schema": { "$ref": "#/components/schemas/Entity" }
                                    }
                                }
                            }
                        }
                    },
                    "post": {
                        "operationId": "createEntity",
                        "security": [{ "bearerAuth": [] }],
                        "responses": { "201": { "description": "created" } }
                    }
                }
            }
        })
    }

    #[test]
    fn tproject_openapi_security_inheritance_override_anonymous_and_closure() {
        let doc = base_tproject_openapi();
        let public = [PublicOpenApiPath::new("GET", "/health-check").expect("valid public path")];

        audit_openapi_31_with_policy(&doc, &OpenApiAuditPolicy::strict())
            .expect("strict 3.1 audit passes");
        audit_security_closure(&doc, &public).expect("security closure passes");

        let err_unlisted =
            audit_security_closure(&doc, &[]).expect_err("unlisted anonymous path must fail");
        assert!(err_unlisted.issues().iter().any(|issue| {
            matches!(
                issue,
                SecurityAuditIssue::UnprotectedOperation {
                    method: OpenApiHttpMethod::Get,
                    path,
                    reason: AnonymousAccessReason::ExplicitEmptySecurity,
                } if path == "/health-check"
            )
        }));

        let mut optional_anon = base_tproject_openapi();
        optional_anon["paths"]["/rest/v1/entities"]["get"]["security"] =
            json!([{}, { "bearerAuth": [] }]);
        assert!(
            audit_security_closure(&optional_anon, &public)
                .expect_err("optional anonymous branch must fail")
                .issues()
                .iter()
                .any(|issue| matches!(
                    issue,
                    SecurityAuditIssue::UnprotectedOperation {
                        method: OpenApiHttpMethod::Get,
                        path,
                        reason: AnonymousAccessReason::OptionalAnonymousBranch,
                    } if path == "/rest/v1/entities"
                ))
        );

        let mut no_top_sec = base_tproject_openapi();
        no_top_sec.as_object_mut().expect("obj").remove("security");
        assert!(
            audit_security_closure(&no_top_sec, &public)
                .expect_err("missing top-level security must fail")
                .issues()
                .iter()
                .any(|issue| matches!(
                    issue,
                    SecurityAuditIssue::UnprotectedOperation {
                        method: OpenApiHttpMethod::Get,
                        path,
                        reason: AnonymousAccessReason::NoSecurityConfigured,
                    } if path == "/rest/v1/entities"
                ))
        );

        let bad_public = [
            PublicOpenApiPath::new("GET", "/health-check").expect("valid"),
            PublicOpenApiPath::new("POST", "/rest/v1/entities").expect("valid"),
            PublicOpenApiPath::new("GET", "/does-not-exist").expect("valid"),
        ];
        let err_bad_public = audit_security_closure(&doc, &bad_public).expect_err("bad allowlist");
        assert!(err_bad_public.issues().iter().any(|issue| {
            matches!(
                issue,
                SecurityAuditIssue::PublicPathIsProtected {
                    method: OpenApiHttpMethod::Post,
                    path,
                } if path == "/rest/v1/entities"
            )
        }));
        assert!(err_bad_public.issues().iter().any(|issue| {
            matches!(
                issue,
                SecurityAuditIssue::PublicPathNotFound {
                    method: OpenApiHttpMethod::Get,
                    path,
                } if path == "/does-not-exist"
            )
        }));

        let mut undeclared = base_tproject_openapi();
        undeclared["paths"]["/rest/v1/entities"]["post"]["security"] = json!([{ "ghostAuth": [] }]);
        assert!(
            audit_security_closure(&undeclared, &public)
                .expect_err("undeclared scheme")
                .issues()
                .iter()
                .any(|issue| matches!(
                    issue,
                    SecurityAuditIssue::UndeclaredSecurityScheme { scheme, .. } if scheme == "ghostAuth"
                ))
        );

        let reordered = json!({
            "paths": doc["paths"],
            "components": doc["components"],
            "security": doc["security"],
            "info": { "version": "1.0.0", "title": "Bytron Synthetic API" },
            "openapi": "3.1.0"
        });
        assert_eq!(
            to_canonical_json(&doc).expect("canonical 1"),
            to_canonical_json(&reordered).expect("canonical 2")
        );
        assert_eq!(
            canonical_openapi_sha256(&doc).expect("sha 1"),
            canonical_openapi_sha256(&reordered).expect("sha 2")
        );
    }
}

/// Streamable HTTP MCP gateway (standard vs `tproject` `McpErrorPolicy`) + JSON-RPC redaction.
#[cfg(feature = "mcp-gateway")]
mod mcp_contracts {
    use axum::body::{Body, to_bytes};
    use axum::extract::Extension;
    use axum::http::{HeaderMap, Request, StatusCode, header};
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::{Value, json};
    use svrkit::core::{ApplicationError, DataIntegrityError, InvalidParameter};
    use svrkit::http::OriginTlsPolicy;
    use svrkit::mcp_gateway::{
        AsyncBearerVerifier, BearerAuthError, BearerAuthPolicy, BearerVerificationRequest,
        DEFAULT_MAX_BODY_BYTES, ErrorCode, McpErrorPolicy, McpGatewayConfig, OriginPolicy,
        ProtectedResourceMetadataBuilder, VerifiedBearerPrincipal,
        map_application_error_to_jsonrpc, map_application_error_to_jsonrpc_with_policy,
        protected_resource_metadata_router, with_mcp_gateway,
    };
    use tower::ServiceExt as _;

    #[derive(Debug, thiserror::Error)]
    #[error("postgres secret connection string=postgres://user:SUPER-SECRET@db/prod")]
    struct SecretPgError;

    struct SyntheticBearerVerifier;

    impl AsyncBearerVerifier for SyntheticBearerVerifier {
        async fn verify(
            &self,
            request: BearerVerificationRequest<'_>,
        ) -> Result<VerifiedBearerPrincipal, BearerAuthError> {
            if request.token == "synthetic-valid-mcp-token" {
                Ok(VerifiedBearerPrincipal::new("mcp-client-01").with_scopes(["mcp:read"]))
            } else {
                Err(BearerAuthError::invalid_token("token rejected"))
            }
        }
    }

    fn tproject_mcp_error_policy() -> McpErrorPolicy {
        McpErrorPolicy::new()
            .with_error_codes(1001, 1002)
            .with_public_message("MCP request rejected")
            .with_title_in_data(true)
            .with_internal_error_data("INTERNAL_ERROR", "服务暂时无法完成请求")
            .with_cookie_rejection("UNAUTHENTICATED", "Unauthorized", Some("about:blank"))
            .with_origin_rejection_jsonrpc("ORIGIN_FORBIDDEN", "不受信任的 Origin")
    }

    fn build_mcp_app(error_policy: Option<McpErrorPolicy>) -> Router {
        let metadata = ProtectedResourceMetadataBuilder::new("https://api.bytron.test/mcp")
            .with_authorization_server("https://auth.bytron.test")
            .with_scopes(["mcp:read"])
            .build()
            .expect("valid metadata");
        let origin_policy = OriginPolicy::allow_missing_validate_present(
            &["https://app.bytron.test"],
            OriginTlsPolicy::RequireHttps,
        )
        .expect("valid origin policy");
        let mut gateway_cfg = McpGatewayConfig::new(
            &["api.bytron.test"],
            origin_policy,
            metadata.clone(),
            BearerAuthPolicy::verified(SyntheticBearerVerifier),
        )
        .expect("valid gateway config");
        if let Some(policy) = error_policy {
            gateway_cfg = gateway_cfg.with_error_policy(policy);
        }

        let mcp_router = with_mcp_gateway(
            Router::new().route(
                "/mcp",
                post(
                    |Extension(principal): Extension<VerifiedBearerPrincipal>,
                     body: axum::body::Bytes| async move {
                        Json(json!({
                            "subject": principal.subject,
                            "bytes": body.len(),
                        }))
                    },
                ),
            ),
            gateway_cfg,
        );
        protected_resource_metadata_router(metadata).merge(mcp_router)
    }

    async fn dispatch(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let resp = app.clone().oneshot(req).await.expect("oneshot");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 128 * 1024)
            .await
            .expect("collect body");
        let json: Value = serde_json::from_slice(&bytes).expect("json body");
        (status, headers, json)
    }

    #[test]
    fn tproject_mcp_jsonrpc_standard_vs_policy_redaction() {
        let policy = tproject_mcp_error_policy();
        let secret_cases = [
            ApplicationError::internal("PG_PANIC", "raw sql crash")
                .with_detail("SELECT * FROM tokens")
                .with_source(SecretPgError),
            ApplicationError::bad_gateway("UPSTREAM_FAIL", "raw upstream error")
                .with_detail("internal host 10.0.0.42"),
            ApplicationError::service_not_ready("db pool exhausted"),
            ApplicationError::gateway_timeout("DB_TIMEOUT", "db statement timeout"),
            ApplicationError::corrupt_fact(DataIntegrityError::with_source(
                "entities",
                "state",
                "corrupt enum 'SECRET_STATE'",
                SecretPgError,
            )),
            ApplicationError::bad_request("MASKED_400", "should still redact")
                .with_source(DataIntegrityError::new("audit", "digest", "bad bytes")),
        ];

        for err in &secret_cases {
            // Standard mode: `-32603`, `"Internal error"`, `data: None`.
            let std_rpc = map_application_error_to_jsonrpc(err);
            assert_eq!(std_rpc.code, ErrorCode::INTERNAL_ERROR);
            assert_eq!(std_rpc.message, "Internal error");
            assert!(std_rpc.data.is_none());

            // Consumer `tproject` policy: `1002`, `"MCP request rejected"`, safe static `data`, zero leak.
            let compat_rpc = map_application_error_to_jsonrpc_with_policy(err, &policy);
            assert_eq!(compat_rpc.code, ErrorCode(1002));
            assert_eq!(compat_rpc.message, "MCP request rejected");
            assert_eq!(
                compat_rpc.data,
                Some(json!({
                    "code": "INTERNAL_ERROR",
                    "title": "服务暂时无法完成请求",
                }))
            );
            for raw in [
                serde_json::to_string(&std_rpc).expect("json"),
                serde_json::to_string(&compat_rpc).expect("json"),
            ] {
                assert!(!raw.contains("SUPER-SECRET"));
                assert!(!raw.contains("SELECT"));
                assert!(!raw.contains("10.0.0.42"));
                assert!(!raw.contains("SECRET_STATE"));
            }
        }

        // Auth (401/403) vs non-auth (422/404) mapping in both standard and tproject policy modes.
        let forbidden = ApplicationError::forbidden("DENIED", "无权访问");
        let std_403 = map_application_error_to_jsonrpc(&forbidden);
        assert_eq!(std_403.code, ErrorCode::INVALID_REQUEST);
        let compat_403 = map_application_error_to_jsonrpc_with_policy(&forbidden, &policy);
        assert_eq!(compat_403.code, ErrorCode(1001));
        assert_eq!(compat_403.message, "MCP request rejected");
        assert_eq!(
            compat_403.data,
            Some(json!({ "code": "DENIED", "title": "无权访问", "status": 403 }))
        );

        let validation = ApplicationError::validation("INVALID_ARGS", "Invalid tool arguments")
            .with_detail("period must be YYYY-MM")
            .with_hint("Pass a valid accounting period")
            .with_invalid_parameters(vec![InvalidParameter::new("period", "malformed")])
            .with_source(SecretPgError);
        let std_422 = map_application_error_to_jsonrpc(&validation);
        assert_eq!(std_422.code, ErrorCode::INVALID_PARAMS);
        assert_eq!(std_422.message, "period must be YYYY-MM");

        let compat_422 = map_application_error_to_jsonrpc_with_policy(&validation, &policy);
        assert_eq!(compat_422.code, ErrorCode(1002));
        assert_eq!(compat_422.message, "MCP request rejected");
        let serialized_422 = serde_json::to_string(&compat_422).expect("serialize 422");
        assert!(serialized_422.contains("INVALID_ARGS"));
        assert!(serialized_422.contains("Invalid tool arguments"));
        assert!(serialized_422.contains("Pass a valid accounting period"));
        assert!(!serialized_422.contains("SUPER-SECRET"));

        let not_found = ApplicationError::not_found("ENTITY_NOT_FOUND", "Entity missing");
        assert_eq!(
            map_application_error_to_jsonrpc(&not_found).code,
            ErrorCode::RESOURCE_NOT_FOUND
        );
        assert_eq!(
            map_application_error_to_jsonrpc_with_policy(&not_found, &policy).code,
            ErrorCode(1002)
        );
    }

    #[tokio::test]
    async fn tproject_mcp_gateway_standard_mode_cookie_host_origin_413_and_rfc9728() {
        let app = build_mcp_app(None);

        let (meta_status, meta_headers, meta_json) = dispatch(
            &app,
            Request::builder()
                .method("GET")
                .uri("/.well-known/oauth-protected-resource/mcp")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(meta_status, StatusCode::OK);
        assert_eq!(
            meta_headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(meta_json["resource"], "https://api.bytron.test/mcp");
        assert_eq!(
            meta_json["authorization_servers"],
            json!(["https://auth.bytron.test"])
        );

        let (ok_status, ok_headers, ok_json) = dispatch(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::AUTHORIZATION, "Bearer synthetic-valid-mcp-token")
                .body(Body::from(r#"{"jsonrpc":"2.0"}"#))
                .expect("req"),
        )
        .await;
        assert_eq!(ok_status, StatusCode::OK);
        assert_eq!(
            ok_headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(ok_json["subject"], "mcp-client-01");

        // Standard Cookie rejection -> 401 COOKIE_NOT_ALLOWED + WWW-Authenticate + no-store.
        let (cookie_status, cookie_headers, cookie_json) = dispatch(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::COOKIE, "__Host-tplatform_web=ambient-session")
                .header(header::AUTHORIZATION, "Bearer synthetic-valid-mcp-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(cookie_status, StatusCode::UNAUTHORIZED);
        assert_eq!(cookie_json["code"], "COOKIE_NOT_ALLOWED");
        assert_eq!(
            cookie_headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(
                "Bearer resource_metadata=\"https://api.bytron.test/.well-known/oauth-protected-resource/mcp\""
            )
        );
        assert_eq!(
            cookie_headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Host rejections (disallowed, missing, duplicate) -> 403 HOST_NOT_ALLOWED.
        for req in [
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "evil.bytron.test")
                .body(Body::empty())
                .expect("req"),
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .body(Body::empty())
                .expect("req"),
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::HOST, "api.bytron.test")
                .body(Body::empty())
                .expect("req"),
        ] {
            let (st, hdrs, body) = dispatch(&app, req).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(body["code"], "HOST_NOT_ALLOWED");
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        }

        // Standard Origin rejections -> 403 RFC 9457 ORIGIN_NOT_ALLOWED.
        for req in [
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .expect("req"),
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .body(Body::empty())
                .expect("req"),
        ] {
            let (st, _, body) = dispatch(&app, req).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(body["code"], "ORIGIN_NOT_ALLOWED");
        }

        // Oversized body (>64 KiB) with and without Content-Length -> 413 PAYLOAD_TOO_LARGE.
        let oversized = vec![b'x'; DEFAULT_MAX_BODY_BYTES + 1];
        for with_cl in [true, false] {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::AUTHORIZATION, "Bearer synthetic-valid-mcp-token");
            if with_cl {
                builder = builder.header(header::CONTENT_LENGTH, oversized.len().to_string());
            }
            let (st, hdrs, body) = dispatch(
                &app,
                builder.body(Body::from(oversized.clone())).expect("req"),
            )
            .await;
            assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(body["code"], "PAYLOAD_TOO_LARGE");
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        }
    }

    #[tokio::test]
    async fn tproject_mcp_gateway_compat_policy_cookie_401_and_origin_403_jsonrpc() {
        let app = build_mcp_app(Some(tproject_mcp_error_policy()));

        // Cookie rejection -> 401 `about:blank` `UNAUTHENTICATED` + WWW-Authenticate challenge + no-store.
        let (cookie_status, cookie_headers, cookie_json) = dispatch(
            &app,
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::COOKIE, "__Host-tplatform_web=ambient-session")
                .header(header::AUTHORIZATION, "Bearer synthetic-valid-mcp-token")
                .body(Body::empty())
                .expect("req"),
        )
        .await;
        assert_eq!(cookie_status, StatusCode::UNAUTHORIZED);
        assert_eq!(cookie_json["type"], "about:blank");
        assert_eq!(cookie_json["code"], "UNAUTHENTICATED");
        assert_eq!(cookie_json["title"], "Unauthorized");
        assert_eq!(
            cookie_headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(
                "Bearer resource_metadata=\"https://api.bytron.test/.well-known/oauth-protected-resource/mcp\""
            )
        );
        assert_eq!(
            cookie_headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        // Origin rejection (disallowed & duplicate) -> 403 legacy JSON-RPC 2.0 envelope + no-store.
        for req in [
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .expect("req"),
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(header::HOST, "api.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .header(header::ORIGIN, "https://app.bytron.test")
                .body(Body::empty())
                .expect("req"),
        ] {
            let (st, hdrs, body) = dispatch(&app, req).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL)
                    .and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            assert_eq!(
                body,
                json!({
                    "jsonrpc": "2.0",
                    "error": {
                        "code": 1001,
                        "message": "MCP request rejected",
                        "data": {
                            "code": "ORIGIN_FORBIDDEN",
                            "title": "不受信任的 Origin",
                            "status": 403,
                        }
                    }
                })
            );
        }
    }
}

/// Phase-A LLM wire-codec contracts (OpenAI reasoning, Gemini thinking + thoughtSignature, Vertex AI).
#[cfg(feature = "llm")]
mod llm_contracts {
    use serde_json::json;
    use svrkit::llm::{
        ChatCompletionRequest, ChatMessage, ReasoningEffort, ThinkingConfig, ThinkingLevel,
        ToolCall, ToolChoice, build_gemini_generate_content_request, build_openai_chat_request,
        parse_gemini_generate_content_response, parse_openai_chat_response,
        resolve_gemini_generate_content_url,
    };

    #[test]
    fn tproject_llm_thinking_thought_signature_tool_choice_usage_and_vertex_urls() {
        let vertex_url = resolve_gemini_generate_content_url(
            "https://us-central1-aiplatform.googleapis.com/v1/projects/bytron/locations/us-central1",
            "gemini-2.5-pro",
        )
        .expect("vertex url");
        assert_eq!(
            vertex_url.as_str(),
            "https://us-central1-aiplatform.googleapis.com/v1/projects/bytron/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
        );

        let gemini_req = ChatCompletionRequest::new(
            "gemini-2.5-pro",
            vec![
                ChatMessage::user("summarize"),
                ChatMessage::assistant_tool_calls(
                    "",
                    vec![
                        ToolCall::new("query_ledger", json!({ "period": "2026-01" }))
                            .with_thought_signature("sig-roundtrip-1"),
                    ],
                ),
            ],
        )
        .with_thinking(ThinkingConfig::new().with_level(ThinkingLevel::Medium))
        .with_tool_choice(ToolChoice::None);

        let g_body = build_gemini_generate_content_request(&gemini_req);
        assert_eq!(
            g_body["generationConfig"]["thinkingConfig"]["thinkingLevel"],
            "MEDIUM"
        );
        assert_eq!(
            g_body["toolConfig"]["functionCallingConfig"]["mode"],
            "NONE"
        );
        assert_eq!(
            g_body["contents"][1]["parts"][0]["thoughtSignature"],
            "sig-roundtrip-1"
        );

        let g_parsed = parse_gemini_generate_content_response(
            &json!({
                "candidates": [{
                    "finishReason": "STOP",
                    "content": {
                        "role": "model",
                        "parts": [{
                            "functionCall": { "name": "query_ledger", "args": {} },
                            "thoughtSignature": "sig-roundtrip-2"
                        }]
                    }
                }],
                "usageMetadata": {
                    "promptTokenCount": 50,
                    "candidatesTokenCount": 20,
                    "totalTokenCount": 100,
                    "cachedContentTokenCount": 40,
                    "thoughtsTokenCount": 30
                }
            })
            .to_string(),
        )
        .expect("parse gemini");
        assert_eq!(
            g_parsed.tool_calls[0].thought_signature.as_deref(),
            Some("sig-roundtrip-2")
        );
        assert_eq!(
            g_parsed.usage.as_ref().and_then(|u| u.cached_tokens),
            Some(40)
        );
        assert_eq!(
            g_parsed.usage.as_ref().and_then(|u| u.reasoning_tokens),
            Some(30)
        );

        let oai_req = ChatCompletionRequest::new("o4-mini", vec![ChatMessage::user("hi")])
            .with_reasoning_effort(ReasoningEffort::High)
            .with_tool_choice(ToolChoice::None);
        let oai_body = build_openai_chat_request(&oai_req);
        assert_eq!(oai_body["reasoning_effort"], "high");
        assert_eq!(oai_body["tool_choice"], "none");

        let oai_parsed = parse_openai_chat_response(
            &json!({
                "choices": [{ "finish_reason": "stop", "message": { "content": "done" } }],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 5,
                    "total_tokens": 15,
                    "prompt_tokens_details": { "cached_tokens": 8 },
                    "completion_tokens_details": { "reasoning_tokens": 4 }
                }
            })
            .to_string(),
        )
        .expect("parse openai");
        assert_eq!(
            oai_parsed.usage.as_ref().and_then(|u| u.cached_tokens),
            Some(8)
        );
        assert_eq!(
            oai_parsed.usage.as_ref().and_then(|u| u.reasoning_tokens),
            Some(4)
        );
    }
}

/// Phase-A object-store `list_prefix` pagination and `last_modified` contracts.
#[cfg(feature = "object-store")]
mod object_store_list_contracts {
    use svrkit::object_store::{
        ListObjectsOptions, LocalFsConfig, LocalFsStorage, ObjectKey, ObjectStorage as _,
        PutOptions, parse_s3_list_objects_v2_xml,
    };

    #[tokio::test]
    async fn tproject_object_store_list_prefix_and_s3_xml_gc_metadata() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = LocalFsStorage::new(LocalFsConfig::new(dir.path())).expect("init");
        for k in ["artifacts/01/a.bin", "artifacts/02/b.bin", "other/c.bin"] {
            storage
                .put(
                    &ObjectKey::parse(k).expect("key"),
                    axum::body::Bytes::from_static(b"data"),
                    PutOptions::new(),
                )
                .await
                .expect("put");
        }

        let p1 = storage
            .list_prefix(
                &ListObjectsOptions::new()
                    .try_with_prefix("artifacts/")
                    .expect("prefix")
                    .with_max_keys(1),
            )
            .await
            .expect("page 1");
        assert!(p1.is_truncated);
        assert_eq!(p1.objects[0].key.as_str(), "artifacts/01/a.bin");
        assert!(p1.objects[0].last_modified.is_some());

        let p2 = storage
            .list_prefix(
                &ListObjectsOptions::new()
                    .try_with_prefix("artifacts/")
                    .expect("prefix")
                    .with_max_keys(1)
                    .with_continuation_token(p1.next_continuation_token.expect("token")),
            )
            .await
            .expect("page 2");
        assert!(!p2.is_truncated);
        assert_eq!(p2.objects.len(), 1);
        assert_eq!(p2.objects[0].key.as_str(), "artifacts/02/b.bin");

        let xml = r#"<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>artifacts/01/a.bin</Key><LastModified>2026-01-15T00:00:00Z</LastModified><Size>4</Size></Contents></ListBucketResult>"#;
        let parsed = parse_s3_list_objects_v2_xml(xml).expect("parse xml");
        assert_eq!(parsed.objects.len(), 1);
        assert!(parsed.objects[0].last_modified.is_some());
    }
}

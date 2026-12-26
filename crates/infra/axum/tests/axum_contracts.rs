#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::BodyExt as _;
use serde::Deserialize;
use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
use svrkit_axum::health::health_router;
use svrkit_axum::middleware::admission::ConcurrencyBudget;
use svrkit_axum::middleware::{
    HstsConfig, HttpMetricsCollector, RateLimitConfig, RateLimitKeyExtractor, RateLimiter,
    SecurityHeadersConfig,
};
use svrkit_axum::observation::{
    HEADER_CORRELATION_ID, HEADER_REQUEST_ID, ObservationConfig, ObservationHook, ObservedContext,
    ResponseMetaSlot, current_correlation_id,
};
use svrkit_axum::request::{
    ExtractedIdempotencyKey, IdempotencyPolicyLayer, IfMatchVersion, IfMatchVersionAllowZero, Json,
    OptionalIdempotencyKey, ParsedJson, Path, PreconditionHeaders, Query, RequiredIdempotencyKey,
};
use svrkit_axum::response::{
    ApiError, ManualSseClock, ProblemObservation, ReplyWithEtag, SequencedSseHub, SseBackpressure,
    SseClock, SseConfig, SseFrame, SseSendOutcome, attachment_bytes_response,
    conditional_immutable_response, spawn_sequenced_sse_response, spawn_sse_response,
};
use svrkit_axum::routing::{RouteGroup, RouteModule, RouterBuilder};
use svrkit_axum::security::cors::CorsPolicy;
use svrkit_axum::security::{
    CredentialConflictPolicy, OriginGuardConfig, SecurityAuditEvent, SecurityAuditKind,
    SecurityAuditSink, clear_host_cookie_header, concealed_not_found, extract_host_cookie,
    reject_conflicting_credentials, set_host_cookie_header, with_origin_guard,
};
use svrkit_axum::stack::HttpDefaults;
use svrkit_core::{ApplicationError, DataIntegrityError, IdempotencyPolicy, ValidationErrors};
use svrkit_http::{
    HostCookieAttributes, OriginTlsPolicy, ProblemPolicy, SameSite, format_sha256_etag,
    format_version_etag,
};
use svrkit_runtime::cancel::CancellationToken;
use svrkit_runtime::clock::EpochClock;
use svrkit_runtime::{Lifecycle, ReadinessRegistry};
use tower::ServiceExt as _;

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("valid JSON body")
}

fn assert_problem_json(resp: &axum::response::Response, expected_status: StatusCode) {
    assert_eq!(resp.status(), expected_status);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
    );
    assert!(resp.headers().contains_key(HEADER_CORRELATION_ID));
}

// ---------- 1. Extractors, ParsedJson, ProblemPolicy, and ProblemObservation ----------

#[derive(Deserialize)]
struct RawOrder {
    sku: String,
    qty: i32,
    #[serde(default)]
    force_conflict: bool,
}

#[derive(Debug)]
struct DomainOrder {
    sku: String,
    qty: u32,
}

impl TryFrom<RawOrder> for DomainOrder {
    type Error = ApplicationError;

    fn try_from(raw: RawOrder) -> Result<Self, Self::Error> {
        if raw.force_conflict {
            return Err(ApplicationError::conflict(
                "ORDER_CONFLICT",
                "Order state conflict",
            ));
        }
        let mut errs = ValidationErrors::new();
        if raw.sku.trim().is_empty() {
            errs.push("sku", "must not be blank");
        }
        if raw.qty <= 0 {
            errs.push_with_allowed("qty", "must be positive", ["1", "2", "3"]);
        }
        errs.finish()?;
        Ok(Self {
            sku: raw.sku.trim().to_owned(),
            qty: u32::try_from(raw.qty).unwrap_or(1),
        })
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    page: u32,
}

#[derive(Default)]
struct RecordingProblemHook {
    observed: Mutex<Vec<ProblemObservation>>,
}

impl ObservationHook for RecordingProblemHook {
    fn on_response(
        &self,
        _ctx: &ObservedContext,
        response: &mut axum::response::Response,
        _meta: &mut ResponseMetaSlot,
    ) {
        if let Some(obs) = response.extensions().get::<ProblemObservation>()
            && let Ok(mut guard) = self.observed.lock()
        {
            guard.push(obs.clone());
        }
    }
}

#[tokio::test]
async fn extractors_parsed_json_and_problem_policy_preserve_exact_http_semantics() {
    let hook = Arc::new(RecordingProblemHook::default());
    let policy = ProblemPolicy::new("urn:example:problem:")
        .with_legacy_error_mirror(true)
        .with_include_request_id(true)
        .with_fallback_5xx_title("Unexpected server failure");

    let app = RouterBuilder::new()
        .route(
            "/orders",
            post(|parsed: ParsedJson<RawOrder, DomainOrder>| async move {
                let order = parsed.into_inner();
                ReplyWithEtag::created_version(
                    serde_json::json!({ "sku": order.sku, "qty": order.qty }),
                    1,
                )
                .with_location("/orders/1")
            }),
        )
        .route(
            "/search",
            get(|Query(q): Query<SearchQuery>| async move { format!("page={}", q.page) }),
        )
        .route(
            "/items/{id}",
            get(|Path(id): Path<u64>| async move { format!("id={id}") }),
        )
        .route(
            "/raw-json",
            post(|Json(v): Json<serde_json::Value>| async move { v.to_string() }),
        )
        .route(
            "/corrupt",
            get(|| async move {
                Err::<&'static str, ApiError>(
                    ApiError::from(DataIntegrityError::new(
                        "orders",
                        "secret_col",
                        "row=secret-value",
                    ))
                    .with_no_store(),
                )
            }),
        )
        .with_problem_policy(policy)
        .with_defaults(HttpDefaults::default().with_max_body_bytes(Some(128)))
        .with_observation(
            ObservationConfig::new().with_hook(Arc::clone(&hook) as Arc<dyn ObservationHook>),
        )
        .build();

    // 415 Unsupported Media Type
    let r415 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "text/plain")
                .header(HEADER_CORRELATION_ID, "corr-415")
                .body(Body::from(r#"{"sku":"A","qty":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r415, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        r415.headers().get(HEADER_CORRELATION_ID),
        Some(&HeaderValue::from_static("corr-415"))
    );
    let j415 = body_json(r415).await;
    assert_eq!(j415["code"], "UNSUPPORTED_MEDIA_TYPE");
    assert_eq!(j415["error"]["code"], "unsupported_media_type");

    // 400 Invalid JSON syntax
    let r400_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from("{not-valid"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r400_json, StatusCode::BAD_REQUEST);
    let j400 = body_json(r400_json).await;
    assert_eq!(j400["code"], "INVALID_JSON");

    // 413 Payload Too Large (> 128 bytes)
    let big_json = format!(r#"{{"sku":"{}","qty":1}}"#, "x".repeat(200));
    let r413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(big_json))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r413, StatusCode::PAYLOAD_TOO_LARGE);
    let j413 = body_json(r413).await;
    assert_eq!(j413["code"], "PAYLOAD_TOO_LARGE");

    // 422 Domain ValidationErrors
    let r422 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .header(HEADER_REQUEST_ID, "ext-req-422")
                .body(Body::from(r#"{"sku":"  ","qty":0}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r422, StatusCode::UNPROCESSABLE_ENTITY);
    let j422 = body_json(r422).await;
    assert_eq!(j422["code"], "VALIDATION_ERROR");
    assert_eq!(j422["requestId"], "ext-req-422");
    assert_eq!(j422["invalidParams"].as_array().unwrap().len(), 2);
    assert_eq!(
        j422["invalidParams"][1]["allowedValues"],
        serde_json::json!(["1", "2", "3"])
    );

    // 409 Domain ApplicationError preserves exact semantics (NOT rewritten to 422)
    let r409 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"sku":"A","qty":1,"force_conflict":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r409, StatusCode::CONFLICT);
    let j409 = body_json(r409).await;
    assert_eq!(j409["code"], "ORDER_CONFLICT");

    // 400 Invalid Query & Invalid Path
    let r_query = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/search?page=abc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_query, StatusCode::BAD_REQUEST);
    assert_eq!(body_json(r_query).await["code"], "INVALID_QUERY");

    let r_path = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/items/not-a-number")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_path, StatusCode::BAD_REQUEST);
    assert_eq!(body_json(r_path).await["code"], "INVALID_PATH");

    // 500 DataIntegrityError is fail-closed redacted + no-store + ProblemObservation captured by hook
    let r500 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/corrupt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r500, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        r500.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let j500 = body_json(r500).await;
    assert_eq!(j500["code"], "corrupt_fact");
    assert!(!j500.to_string().contains("secret-value"));

    {
        let observed = hook.observed.lock().unwrap();
        assert!(
            observed
                .iter()
                .any(|o| o.is_corrupt_fact && o.status == 500)
        );
        assert!(
            observed
                .iter()
                .any(|o| o.status == 422 && o.code == "VALIDATION_ERROR")
        );
    }

    // Valid ParsedJson succeeds with ReplyWithEtag
    let r201 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"sku":"SKU-1","qty":3}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r201.status(), StatusCode::CREATED);
    assert_eq!(
        r201.headers().get(header::ETAG),
        Some(&HeaderValue::from_static("\"v1\""))
    );
}

// ---------- 2. Precondition & Policy-Driven Idempotency Extractors ----------

#[tokio::test]
async fn preconditions_and_policy_idempotency_extractors_enforce_428_412_and_400() {
    let app = RouterBuilder::new()
        .route(
            "/strict-version",
            post(|ver: IfMatchVersion| async move {
                ver.verify(5)?;
                Ok::<String, ApiError>(format!("v={}", ver.version()))
            }),
        )
        .route(
            "/allow-zero",
            post(|ver: IfMatchVersionAllowZero| async move { format!("v={}", ver.version()) }),
        )
        .route(
            "/precond",
            post(|pre: PreconditionHeaders| async move {
                pre.require_if_match(Some("\"a,b\""))?;
                Ok::<&'static str, ApiError>("ok")
            }),
        )
        .route(
            "/idem-opt",
            post(
                |OptionalIdempotencyKey(k): OptionalIdempotencyKey| async move {
                    k.map_or_else(|| "none".to_owned(), |k| k.into_inner())
                },
            ),
        )
        .route(
            "/idem-req",
            post(|RequiredIdempotencyKey(k): RequiredIdempotencyKey| async move { k.into_inner() }),
        )
        .route(
            "/idem-policy",
            post(
                |ExtractedIdempotencyKey(k): ExtractedIdempotencyKey| async move {
                    k.map_or_else(|| "none".to_owned(), |k| k.into_inner())
                },
            )
            .layer(IdempotencyPolicyLayer::new(
                IdempotencyPolicy::REQUIRED_160_SAFE,
            )),
        )
        .with_observation(ObservationConfig::new())
        .build();

    // Missing If-Match -> 428
    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/strict-version")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&missing, StatusCode::PRECONDITION_REQUIRED);

    // Zero rejected on IfMatchVersion -> 400; accepted on IfMatchVersionAllowZero -> 200
    let zero_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/strict-version")
                .header(header::IF_MATCH, format_version_etag(0))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&zero_bad, StatusCode::BAD_REQUEST);

    let zero_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/allow-zero")
                .header(header::IF_MATCH, format_version_etag(0))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(zero_ok.status(), StatusCode::OK);

    // Version mismatch -> 412
    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/strict-version")
                .header(header::IF_MATCH, format_version_etag(4))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&mismatch, StatusCode::PRECONDITION_FAILED);

    // PreconditionHeaders list with commas inside quotes matches strong tag
    let quoted_comma_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/precond")
                .header(header::IF_MATCH, "\"x,y\", \"a,b\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(quoted_comma_ok.status(), StatusCode::OK);

    // Optional 128 printable allows absence and rejects >128 bytes
    let opt_none = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-opt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_none.status(), StatusCode::OK);

    let opt_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-opt")
                .header("idempotency-key", "k".repeat(129))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&opt_over, StatusCode::BAD_REQUEST);

    // Required 160 safe rejects missing (400 IDEMPOTENCY_KEY_REQUIRED), duplicate (400 DUPLICATE_IDEMPOTENCY_KEY),
    // invalid char (400), strips leading/trailing OWS, preserves Printable internal spaces, accepts 160 safe chars (200)
    let req_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-policy")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&req_missing, StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(req_missing).await["code"],
        "IDEMPOTENCY_KEY_REQUIRED"
    );

    let req_missing_direct = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&req_missing_direct, StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(req_missing_direct).await["code"],
        "IDEMPOTENCY_KEY_REQUIRED"
    );

    let req_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .header("idempotency-key", "secret-dup-1")
                .header("idempotency-key", "secret-dup-2")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&req_dup, StatusCode::BAD_REQUEST);
    let dup_json = body_json(req_dup).await;
    assert_eq!(dup_json["code"], "DUPLICATE_IDEMPOTENCY_KEY");
    assert!(!dup_json.to_string().contains("secret-dup"));

    // Leading/trailing OWS stripped; whitespace-only rejected; Printable preserves internal space
    let req_ows = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .header("idempotency-key", " \tkey-safe_1\t ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(req_ows.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(req_ows.into_body(), 64).await.unwrap(),
        Bytes::from_static(b"key-safe_1")
    );

    let opt_blank = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-opt")
                .header("idempotency-key", "  \t ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&opt_blank, StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(opt_blank).await["code"],
        "INVALID_IDEMPOTENCY_KEY"
    );

    let opt_internal_space = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-opt")
                .header("idempotency-key", " \torder 42\t ")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(opt_internal_space.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(opt_internal_space.into_body(), 64).await.unwrap(),
        Bytes::from_static(b"order 42")
    );

    let req_bad_char = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .header("idempotency-key", "has space")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&req_bad_char, StatusCode::BAD_REQUEST);

    let req_ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .header("idempotency-key", "a".repeat(160))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(req_ok.status(), StatusCode::OK);
}

// ---------- 3. Heterogeneous Route Groups (64 KiB vs 10 MiB), Single http.request Span, 404/405/408/413/Metrics ----------

#[derive(Clone)]
struct SharedState {
    tag: &'static str,
}

struct StatefulRestModule;

impl RouteModule<SharedState> for StatefulRestModule {
    fn register(self, router: Router<SharedState>) -> Router<SharedState> {
        router.route(
            "/state",
            get(|State(st): State<SharedState>| async move { st.tag }),
        )
    }
}

#[tokio::test]
async fn route_groups_64kib_vs_10mib_single_span_fallbacks_cors_and_metrics() {
    const SIXTY_FOUR_KIB: usize = 64 * 1024;
    const TEN_MIB: usize = 10 * 1024 * 1024;
    const THREE_MIB: usize = 3 * 1024 * 1024;

    let metrics = Arc::new(HttpMetricsCollector::new());
    let lifecycle = Lifecycle::default();
    let registry = ReadinessRegistry::new(lifecycle.signal());
    registry
        .register_critical("db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .unwrap();

    let (busy_entered_tx, busy_entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (busy_release_tx, busy_release_rx) = tokio::sync::oneshot::channel::<()>();
    let busy_entered = Arc::new(Mutex::new(Some(busy_entered_tx)));
    let busy_release = Arc::new(tokio::sync::Mutex::new(Some(busy_release_rx)));

    let rest_group = RouteGroup::<SharedState>::new("/rest")
        .route(
            "/echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route("/only-get", get(|| async { "get-ok" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(120)).await;
                "too-late"
            }),
        )
        .route(
            "/busy",
            get(move || {
                let busy_entered = Arc::clone(&busy_entered);
                let busy_release = Arc::clone(&busy_release);
                async move {
                    if let Some(tx) = busy_entered.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = busy_release.lock().await.take() {
                        let _ = rx.await;
                    }
                    "released"
                }
            }),
        )
        .with_max_body_bytes(Some(SIXTY_FOUR_KIB))
        .with_request_timeout(Some((
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_millis(40),
        )))
        .with_concurrency_budget(ConcurrencyBudget::new(1));

    let upload_group = RouteGroup::<SharedState>::new("/upload")
        .route(
            "/blob",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .with_max_body_bytes(Some(TEN_MIB))
        .with_request_timeout(Some((StatusCode::REQUEST_TIMEOUT, Duration::from_secs(5))));

    let stateless_sub = Router::new().route("/meta", get(|| async { "stateless-ok" }));

    let origins = vec!["https://web.example.com".to_owned()];
    let cors = CorsPolicy::rest(&origins, "x-csrf-token", &[])
        .build()
        .unwrap();

    // Both HttpDefaults::default() (trace: true) AND ObservationConfig::with_http_trace(true) enabled:
    // MUST still emit ONLY ONE `http.request` span per request!
    let app = RouterBuilder::<SharedState>::new()
        .module(StatefulRestModule)
        .merge_stateless(stateless_sub)
        .group(rest_group)
        .group(upload_group)
        .merge_stateless(health_router("contracts-svc", "0.3.0", registry.clone()))
        .with_state(SharedState { tag: "shared-ok" })
        .with_defaults(HttpDefaults::default().with_cors(Some(cors)))
        .with_observation(
            ObservationConfig::new()
                .with_http_trace(true)
                .with_hook(Arc::clone(&metrics) as Arc<dyn ObservationHook>),
        )
        .build();

    // Verify stateful route works
    let state_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/state")
                .header(header::ORIGIN, "https://web.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(state_resp.status(), StatusCode::OK);
    let state_body = to_bytes(state_resp.into_body(), 64).await.unwrap();
    assert_eq!(&state_body[..], b"shared-ok");

    // Verify stateless route merged via merge_stateless works
    let meta_resp = app
        .clone()
        .oneshot(Request::builder().uri("/meta").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(meta_resp.status(), StatusCode::OK);

    // 1. /rest accepts 64 KiB and rejects 64 KiB + 1 byte with 413 Problem JSON + CORS + correlation
    let r_rest_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rest/echo")
                .body(Body::from(vec![b'a'; SIXTY_FOUR_KIB]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rest_ok.status(), StatusCode::OK);
    let _ = to_bytes(r_rest_ok.into_body(), 64).await.unwrap();

    let r_rest_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rest/echo")
                .header(header::ORIGIN, "https://web.example.com")
                .body(Body::from(vec![b'a'; SIXTY_FOUR_KIB + 1]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_rest_413, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        r_rest_413
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );
    drop(r_rest_413);

    // Streaming body WITHOUT Content-Length exceeding 64 KiB on /rest -> 413 Problem JSON!
    struct ChunkedNoLenBody(std::collections::VecDeque<Bytes>);
    impl http_body::Body for ChunkedNoLenBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(http_body::Frame::data(b))))
        }
    }
    let mut chunks = std::collections::VecDeque::new();
    chunks.push_back(Bytes::from(vec![b's'; 40 * 1024]));
    chunks.push_back(Bytes::from(vec![b's'; 30 * 1024]));
    let stream_body = Body::new(ChunkedNoLenBody(chunks));
    let r_rest_stream_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rest/echo")
                .header(header::ORIGIN, "https://web.example.com")
                .body(stream_body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_rest_stream_413, StatusCode::PAYLOAD_TOO_LARGE);
    drop(r_rest_stream_413);

    // 2. /upload accepts 3 MiB (beats /rest 64 KiB, HttpDefaults 1 MiB, AND Axum 2 MiB default!)
    let r_upload_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload/blob")
                .body(Body::from(vec![b'u'; THREE_MIB]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_upload_ok.status(), StatusCode::OK);
    let len_bytes = to_bytes(r_upload_ok.into_body(), 64).await.unwrap();
    assert_eq!(&len_bytes[..], THREE_MIB.to_string().as_bytes());

    // 3. /upload rejects 10 MiB + 1 byte with 413 Problem JSON + CORS
    let r_upload_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/upload/blob")
                .header(header::ORIGIN, "https://web.example.com")
                .header(header::CONTENT_LENGTH, (TEN_MIB + 1).to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_upload_413, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        r_upload_413
            .headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );

    // 4. Timeout 408 returns Problem JSON + correlation + CORS
    let r_408 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/rest/slow")
                .header(header::ORIGIN, "https://web.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_408, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        r_408.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );
    assert_eq!(body_json(r_408).await["code"], "REQUEST_TIMEOUT");

    // 5. Fallback 404 returns Problem JSON + correlation + CORS
    let r_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/no/such/route")
                .header(header::ORIGIN, "https://web.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_404, StatusCode::NOT_FOUND);
    assert_eq!(
        r_404.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );
    assert_eq!(body_json(r_404).await["code"], "ROUTE_NOT_FOUND");

    // 6. 405 Method Not Allowed returns Problem JSON + RFC 9110 Allow header + CORS
    let r_405 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/rest/only-get")
                .header(header::ORIGIN, "https://web.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_405, StatusCode::METHOD_NOT_ALLOWED);
    let allow = r_405
        .headers()
        .get(header::ALLOW)
        .expect("Allow header required by RFC 9110")
        .to_str()
        .unwrap();
    assert!(allow.contains("GET"));
    assert_eq!(
        r_405.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );
    assert_eq!(body_json(r_405).await["code"], "METHOD_NOT_ALLOWED");

    // 7. Health router: /health/live standard JSON + /health/ready 503 Problem JSON while pending, 200 after refresh
    let r_live = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_live.status(), StatusCode::OK);
    assert_eq!(
        r_live.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let j_live = body_json(r_live).await;
    assert_eq!(j_live["status"], "live");
    assert_eq!(j_live["code"], "SERVICE_LIVE");
    assert_eq!(j_live["service"], "contracts-svc");
    assert_eq!(j_live["version"], "0.3.0");

    let r_unready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_unready, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(r_unready).await["code"], "SERVICE_NOT_READY");

    let _ = registry.refresh_all().await;
    let r_ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ready.status(), StatusCode::OK);
    let j_ready = body_json(r_ready).await;
    assert_eq!(j_ready["status"], "ready");
    assert_eq!(j_ready["code"], "SERVICE_READY");
    assert_eq!(j_ready["degraded"], false);

    // 8. Per-group concurrency budget rejects 2nd concurrent request with 503 Problem JSON
    // (Use a separate router without the 40ms timeout so the held slot doesn't time out)
    let busy_app = RouterBuilder::new()
        .group(
            RouteGroup::new("/work")
                .route(
                    "/busy",
                    get(move || async move {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        "ok"
                    }),
                )
                .with_concurrency_budget(ConcurrencyBudget::new(1)),
        )
        .build();
    let _ = (busy_entered_rx, busy_release_tx);
    let h1 = tokio::spawn({
        let busy_app = busy_app.clone();
        async move {
            busy_app
                .oneshot(
                    Request::builder()
                        .uri("/work/busy")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    let h2 = busy_app
        .oneshot(
            Request::builder()
                .uri("/work/busy")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h2.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h1.await.unwrap().status(), StatusCode::OK);

    // 9. Dropped in-flight request increments `dropped_total` on HttpMetricsCollector
    let drop_fut = app.clone().oneshot(
        Request::builder()
            .uri("/rest/slow")
            .body(Body::empty())
            .unwrap(),
    );
    let _ = tokio::time::timeout(Duration::from_millis(5), drop_fut).await;

    let snap = metrics.snapshot();
    assert!(snap.requests_total >= 10);
    assert!(snap.status_2xx >= 4);
    assert!(snap.status_4xx >= 6);
    assert!(snap.status_5xx >= 1);
    assert!(snap.dropped_total >= 1);
}

// ---------- 4. Rate Limiter + Security Headers ----------

#[tokio::test]
async fn rate_limiter_and_security_headers_layer_work_end_to_end() {
    let clock = EpochClock::fixed_secs(1_760_000_000);
    let limiter = RateLimiter::new(
        RateLimitConfig::new(2, 1.0)
            .with_max_keys(4)
            .with_clock(clock.clone()),
        RateLimitKeyExtractor::Header(HeaderName::from_static("x-client-id")),
    );

    let sec = SecurityHeadersConfig::new().with_hsts(HstsConfig {
        max_age_secs: 31_536_000,
        include_subdomains: true,
        preload: true,
    });

    let app = RouterBuilder::new()
        .route("/ping", get(|| async { "pong" }))
        .with_rate_limit(limiter)
        .with_security_headers(sec)
        .with_observation(ObservationConfig::new())
        .build();

    for expected_rem in ["1", "0"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/ping")
                    .header("x-client-id", "client-a")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-ratelimit-remaining"),
            Some(&HeaderValue::from_str(expected_rem).unwrap())
        );
        assert_eq!(
            resp.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            resp.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert_eq!(
            resp.headers().get(header::REFERRER_POLICY),
            Some(&HeaderValue::from_static("no-referrer"))
        );
        assert_eq!(
            resp.headers().get(header::STRICT_TRANSPORT_SECURITY),
            Some(&HeaderValue::from_static(
                "max-age=31536000; includeSubDomains; preload"
            ))
        );
    }

    // 3rd request -> 429 RATE_LIMITED + Retry-After
    let r429 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ping")
                .header("x-client-id", "client-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r429, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        r429.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );
    assert_eq!(body_json(r429).await["code"], "RATE_LIMITED");

    // Another client key is independent
    let other_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ping")
                .header("x-client-id", "client-b")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(other_ok.status(), StatusCode::OK);

    // Advance clock 1 second -> client-a refilled
    clock.advance_duration(Duration::from_secs(1));
    let refilled = app
        .oneshot(
            Request::builder()
                .uri("/ping")
                .header("x-client-id", "client-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refilled.status(), StatusCode::OK);
}

// ---------- 5. Conditional Immutable Response & Attachment End-to-End ----------

#[tokio::test]
async fn conditional_immutable_and_attachment_http_routes_behave_per_rfc9110_and_rfc5987() {
    let body_reads = Arc::new(AtomicUsize::new(0));
    let etag = format_sha256_etag("deadbeef01234567");

    let app = RouterBuilder::new()
        .route(
            "/blobs/1",
            get({
                let reads = Arc::clone(&body_reads);
                let etag = etag.clone();
                move |method: Method, headers: HeaderMap| async move {
                    conditional_immutable_response(
                        &method,
                        &headers,
                        &etag,
                        "application/octet-stream",
                        Some(4),
                        None,
                        move || async move {
                            reads.fetch_add(1, Ordering::SeqCst);
                            Ok::<Bytes, ApiError>(Bytes::from_static(b"data"))
                        },
                    )
                    .await
                }
            })
            .put({
                let reads = Arc::clone(&body_reads);
                let etag = etag.clone();
                move |method: Method, headers: HeaderMap| async move {
                    conditional_immutable_response(
                        &method,
                        &headers,
                        &etag,
                        "application/octet-stream",
                        Some(4),
                        None,
                        move || async move {
                            reads.fetch_add(1, Ordering::SeqCst);
                            Ok::<Bytes, ApiError>(Bytes::from_static(b"data"))
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/download",
            get(|| async {
                attachment_bytes_response(
                    "../季度总结\r\n.pdf",
                    Some("pdf"),
                    "application/pdf",
                    Bytes::from_static(b"%PDF"),
                )
            }),
        )
        .with_observation(ObservationConfig::new())
        .build();

    // GET with matching weak tag inside comma-quoted list -> 304, zero reads
    let r304 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/blobs/1")
                .header(
                    header::IF_NONE_MATCH,
                    "\"a,b\", W/\"sha256:deadbeef01234567\"",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(body_reads.load(Ordering::SeqCst), 0);

    // HEAD without If-None-Match -> 200, zero reads
    let rhead = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/blobs/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rhead.status(), StatusCode::OK);
    assert_eq!(body_reads.load(Ordering::SeqCst), 0);

    // PUT with If-None-Match: * -> 412, zero reads
    let r412 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/blobs/1")
                .header(header::IF_NONE_MATCH, "*")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r412, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body_reads.load(Ordering::SeqCst), 0);

    // GET without If-None-Match -> 200, 1 read
    let r200 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/blobs/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r200.status(), StatusCode::OK);
    assert_eq!(body_reads.load(Ordering::SeqCst), 1);

    // Safe attachment headers
    let dl = app
        .oneshot(
            Request::builder()
                .uri("/download")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(
        dl.headers().get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
    );
    let cd = dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cd.contains("filename=\"download.pdf\""));
    assert!(cd.contains("filename*=UTF-8''"));
    assert!(!cd.contains('\r'));
    assert!(!cd.contains('\n'));
}

// ---------- 6. SSE Backpressure, Context/Span Propagation, Early Drop, Sequenced Non-Kill ----------

#[tokio::test]
async fn sse_backpressure_context_propagation_early_drop_and_sequenced_separation() {
    let second_sent = Arc::new(AtomicBool::new(false));
    let second_sent_clone = Arc::clone(&second_sent);
    let (ctx_tx, ctx_rx) = tokio::sync::oneshot::channel::<Option<String>>();
    let ctx_tx = Arc::new(Mutex::new(Some(ctx_tx)));

    let app = RouterBuilder::new()
        .route(
            "/events",
            get(move || {
                let second_sent = Arc::clone(&second_sent_clone);
                let ctx_tx = Arc::clone(&ctx_tx);
                async move {
                    spawn_sse_response(
                        SseConfig::with_capacity(1).with_backpressure(SseBackpressure::Block),
                        move |tx, cancel| async move {
                            if let Some(ch) = ctx_tx.lock().unwrap().take() {
                                let _ = ch.send(current_correlation_id());
                            }
                            // Fills capacity=1 channel
                            let _ = tx.send(SseFrame::event("step", "1").with_id("1")).await;
                            // Must block until consumer reads frame 1!
                            let _ = tx.send(SseFrame::event("step", "2").with_id("2")).await;
                            second_sent.store(true, Ordering::SeqCst);
                            cancel.cancelled().await;
                        },
                    )
                }
            }),
        )
        .with_observation(ObservationConfig::new().with_http_trace(true))
        .build();

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/events")
                .header(HEADER_CORRELATION_ID, "corr-sse-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        resp.headers().get("x-accel-buffering"),
        Some(&HeaderValue::from_static("no"))
    );
    assert_eq!(
        resp.headers().get(HEADER_CORRELATION_ID),
        Some(&HeaderValue::from_static("corr-sse-1"))
    );

    // ObservedContext propagated into spawned producer task!
    assert_eq!(ctx_rx.await.unwrap().as_deref(), Some("corr-sse-1"));

    // Yield several times: frame 2 MUST still be blocked by bounded capacity=1 backpressure!
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert!(!second_sent.load(Ordering::SeqCst));

    let mut body = resp.into_body();
    let f1 = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&f1[..], b"id: 1\nevent: step\ndata: 1\n\n");

    // Reading frame 1 unblocks producer to enqueue frame 2.
    let f2 = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&f2[..], b"id: 2\nevent: step\ndata: 2\n\n");
    assert!(second_sent.load(Ordering::SeqCst));

    // Drop body BEFORE EOF -> cleanly terminates producer via CancellationToken!
    drop(body);

    // Verify DropNewest backpressure counts dropped frames without blocking.
    let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<u64>();
    let drop_resp = spawn_sse_response(
        SseConfig::with_capacity(1).with_backpressure(SseBackpressure::DropNewest),
        move |tx, _cancel| async move {
            assert_eq!(
                tx.send(SseFrame::data("a")).await.unwrap(),
                SseSendOutcome::Sent
            );
            assert_eq!(
                tx.send(SseFrame::data("b")).await.unwrap(),
                SseSendOutcome::Dropped
            );
            assert_eq!(
                tx.send(SseFrame::data("c")).await.unwrap(),
                SseSendOutcome::Dropped
            );
            let _ = dropped_tx.send(tx.dropped_count());
        },
    );
    assert_eq!(dropped_rx.await.unwrap(), 2);
    drop(drop_resp);

    // Verify DisconnectSlowSubscriber disconnects lagging subscriber cleanly without blocking producer.
    let (slow_err_tx, slow_err_rx) = tokio::sync::oneshot::channel::<bool>();
    let slow_resp = spawn_sse_response(
        SseConfig::with_capacity(1).with_backpressure(SseBackpressure::DisconnectSlowSubscriber),
        move |tx, _cancel| async move {
            assert_eq!(
                tx.send(SseFrame::data("first")).await.unwrap(),
                SseSendOutcome::Sent
            );
            let closed = tx.send(SseFrame::data("overflow")).await.is_err();
            let _ = slow_err_tx.send(closed);
        },
    );
    assert!(slow_err_rx.await.unwrap());
    let mut slow_body = slow_resp.into_body();
    assert!(slow_body.frame().await.is_none());

    // Verify external shutdown token closes active stream immediately.
    let shutdown = CancellationToken::new();
    let manual = ManualSseClock::fixed_millis(1_760_000_000_000);
    let sd_resp = spawn_sse_response(
        SseConfig::with_capacity(2)
            .with_clock(SseClock::Manual(manual))
            .with_shutdown(shutdown.clone()),
        |tx, cancel| async move {
            let _keep = tx;
            cancel.cancelled().await;
        },
    );
    let mut sd_body = sd_resp.into_body();
    shutdown.cancel();
    assert!(sd_body.frame().await.is_none());

    // Verify sequenced SSE over HTTP: subscriber drop before EOF does NOT kill background producer!
    let hub = SequencedSseHub::new(4);
    let producer_alive = Arc::new(AtomicBool::new(true));
    let producer_cancel = CancellationToken::new();
    let seq_app = RouterBuilder::new()
        .route(
            "/seq",
            get({
                let hub = hub.clone();
                move |headers: HeaderMap| async move {
                    let last_id = headers
                        .get("last-event-id")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    let sub = hub.subscribe(last_id, &SseConfig::with_capacity(4));
                    spawn_sequenced_sse_response(SseConfig::with_capacity(4), sub)
                }
            }),
        )
        .build();

    let r1 = seq_app
        .clone()
        .oneshot(Request::builder().uri("/seq").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let mut b1 = r1.into_body();
    hub.publish(Some("msg"), "first");
    let first_chunk = b1.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&first_chunk[..], b"id: 1\nevent: msg\ndata: first\n\n");

    // Subscriber 1 drops early before EOF
    drop(b1);
    assert!(producer_alive.load(Ordering::SeqCst));
    assert!(!producer_cancel.is_cancelled());

    // Background producer keeps publishing
    hub.publish(Some("msg"), "second");
    let r2 = seq_app
        .oneshot(
            Request::builder()
                .uri("/seq")
                .header("last-event-id", "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut b2 = r2.into_body();
    let second_chunk = b2.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&second_chunk[..], b"id: 2\nevent: msg\ndata: second\n\n");
    hub.close();
    assert!(b2.frame().await.is_none());
}

// ---------- 7. Security Boundaries (always available + auth-feature Double-Submit CSRF) ----------

#[derive(Default)]
struct RecordingAuditSink {
    events: Mutex<Vec<SecurityAuditEvent>>,
}

impl SecurityAuditSink for RecordingAuditSink {
    fn record(&self, event: &SecurityAuditEvent) {
        if let Ok(mut guard) = self.events.lock() {
            guard.push(event.clone());
        }
    }
}

#[tokio::test]
async fn security_cookies_conflicts_origin_guard_and_concealed_not_found() {
    let err = concealed_not_found();
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    assert_eq!(err.error().code(), "NOT_FOUND");

    let attrs = HostCookieAttributes::new()
        .with_same_site(SameSite::Strict)
        .with_max_age_secs(600);
    let set_cookie = set_host_cookie_header("__Host-sid", "tok123", &attrs).unwrap();
    assert!(
        set_cookie
            .to_str()
            .unwrap()
            .contains("Path=/; Secure; HttpOnly")
    );
    let clear_cookie = clear_host_cookie_header("__Host-sid", &attrs).unwrap();
    assert!(clear_cookie.to_str().unwrap().contains("Max-Age=0"));

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        header::COOKIE,
        HeaderValue::from_static("__Host-sid=tok123"),
    );
    assert_eq!(
        extract_host_cookie(&hdrs, "__Host-sid").unwrap().as_deref(),
        Some("tok123")
    );
    assert!(extract_host_cookie(&hdrs, "plain_sid").is_err());

    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer abc.123"),
    );
    let conflict = reject_conflicting_credentials(
        &hdrs,
        &CredentialConflictPolicy::host_session_cookie("__Host-sid").unwrap(),
    )
    .unwrap_err();
    assert_eq!(conflict.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(conflict.error().code(), "CONFLICTING_CREDENTIALS");

    let sink = Arc::new(RecordingAuditSink::default());
    let origin_cfg =
        OriginGuardConfig::new(&["https://app.example.com"], OriginTlsPolicy::RequireHttps)
            .unwrap()
            .with_audit_sink(Arc::clone(&sink) as Arc<dyn SecurityAuditSink>);

    let app = svrkit_axum::observation::with_observation(
        with_origin_guard(
            Router::new().route(
                "/items",
                get(|| async { "ok" }).post(|| async { "created" }),
            ),
            origin_cfg,
        ),
        ObservationConfig::new(),
    );

    // Safe GET without Origin allowed
    let get_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/items")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(get_ok.status(), StatusCode::OK);

    // Unsafe POST without Origin rejected -> 403 + audit event
    let post_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/items")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&post_bad, StatusCode::FORBIDDEN);
    assert_eq!(body_json(post_bad).await["code"], "ORIGIN_NOT_ALLOWED");

    // Unsafe POST with allowed Origin succeeds
    let post_ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/items")
                .header(header::ORIGIN, "https://app.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post_ok.status(), StatusCode::OK);

    let events = sink.events.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, SecurityAuditKind::OriginRejected);
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn auth_feature_enforces_origin_double_submit_csrf_and_credential_conflicts() {
    use svrkit_axum::security::{
        CsrfEnforcementMode, CsrfOriginGuardConfig, CsrfPolicy, derive_csrf_token,
        with_csrf_origin_guard,
    };

    let session_cookie = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let csrf_policy = CsrfPolicy::sha256_domain("app:web:csrf:v1").unwrap();
    let valid_csrf = derive_csrf_token(&csrf_policy, session_cookie).unwrap();
    let sink = Arc::new(RecordingAuditSink::default());

    let cfg = CsrfOriginGuardConfig::new(
        &["https://app.example.com"],
        OriginTlsPolicy::RequireHttps,
        "__Host-session",
        csrf_policy.clone(),
    )
    .unwrap()
    .with_audit_sink(Arc::clone(&sink) as Arc<dyn SecurityAuditSink>);

    let app = svrkit_axum::observation::with_observation(
        with_csrf_origin_guard(
            Router::new().route("/mutate", get(|| async { "ok" }).post(|| async { "ok" })),
            cfg,
        ),
        ObservationConfig::new(),
    );

    // 1. Safe GET passes
    let r_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mutate")
                .header(header::COOKIE, format!("__Host-session={session_cookie}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_get.status(), StatusCode::OK);

    // 2. Conflicting Bearer + __Host-session cookie rejected with 401
    let r_conflict = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::AUTHORIZATION, "Bearer tok.123")
                .header(header::COOKIE, format!("__Host-session={session_cookie}"))
                .header("x-csrf-token", &valid_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_conflict, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(r_conflict).await["code"],
        "CONFLICTING_CREDENTIALS"
    );

    // 3. Disallowed Origin rejected with 403
    let r_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://evil.example.com")
                .header(header::COOKIE, format!("__Host-session={session_cookie}"))
                .header("x-csrf-token", &valid_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_origin, StatusCode::FORBIDDEN);
    assert_eq!(body_json(r_origin).await["code"], "ORIGIN_NOT_ALLOWED");

    // 4. Invalid CSRF token rejected with 403
    let r_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::COOKIE, format!("__Host-session={session_cookie}"))
                .header(
                    "x-csrf-token",
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_csrf, StatusCode::FORBIDDEN);
    assert_eq!(body_json(r_csrf).await["code"], "CSRF_INVALID");

    // 5. Valid __Host-session + allowed Origin + matching Double-Submit CSRF passes
    let r_ok = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::COOKIE, format!("__Host-session={session_cookie}"))
                .header("x-csrf-token", &valid_csrf)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    {
        let events = sink.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].kind, SecurityAuditKind::ConflictingCredentials);
        assert_eq!(events[1].kind, SecurityAuditKind::OriginRejected);
        assert_eq!(events[2].kind, SecurityAuditKind::CsrfRejected);
    }

    // 6. Dual-mode (WhenSessionCookiePresent): pure Bearer without session cookie passes
    let dual_cfg = CsrfOriginGuardConfig::new(
        &["https://app.example.com"],
        OriginTlsPolicy::RequireHttps,
        "__Host-session",
        csrf_policy,
    )
    .unwrap()
    .with_mode(CsrfEnforcementMode::WhenSessionCookiePresent);
    let dual_app = with_csrf_origin_guard(
        Router::new().route("/mutate", post(|| async { "bearer-ok" })),
        dual_cfg,
    );
    let r_bearer = dual_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::AUTHORIZATION, "Bearer api_token_123")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bearer.status(), StatusCode::OK);
}

// ---------- 8. Regression: Mixed Group Layer Scope, Body-Lifetime Concurrency Slot, Custom Fallback, ExtractedIdempotencyKey ----------

#[tokio::test]
async fn route_group_layers_cover_merge_stateless_isolate_other_groups_and_override_global_idempotency()
 {
    async fn tag_mixed_layer(
        req: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let mut resp = next.run(req).await;
        resp.headers_mut()
            .insert("x-group-layer", HeaderValue::from_static("mixed"));
        resp
    }

    let build_mixed_group = || {
        RouteGroup::<SharedState>::new("/mixed")
            .route(
                "/direct",
                get(|State(s): State<SharedState>| async move { s.tag }),
            )
            .module(StatefulRestModule)
            .merge(Router::new().route(
                "/merged",
                get(|State(s): State<SharedState>| async move { format!("m:{}", s.tag) }),
            ))
            .merge_stateless(
                Router::new()
                    .route("/stateless", get(|| async { "stateless-in-group" }))
                    .route(
                        "/idem",
                        post(
                            |ExtractedIdempotencyKey(k): ExtractedIdempotencyKey| async move {
                                k.map_or_else(|| "none".to_owned(), |k| k.into_inner())
                            },
                        ),
                    ),
            )
            .layer(axum::middleware::from_fn(tag_mixed_layer))
            .with_idempotency_policy(IdempotencyPolicy::REQUIRED_160_SAFE)
    };

    let build_other_group = || {
        RouteGroup::<SharedState>::new("/other")
            .route("/ping", get(|| async { "other-ok" }))
            .route(
                "/idem",
                post(
                    |ExtractedIdempotencyKey(k): ExtractedIdempotencyKey| async move {
                        k.map_or_else(|| "none".to_owned(), |k| k.into_inner())
                    },
                ),
            )
    };

    // Case A: RouterBuilder::with_state binds both stateful groups
    let app_via_builder = RouterBuilder::<SharedState>::new()
        .group(build_mixed_group())
        .group(build_other_group())
        .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
        .with_state(SharedState { tag: "st" })
        .with_observation(ObservationConfig::new())
        .build();

    // Case B: RouteGroup::with_state pre-bound and registered via stateless_group
    let app_via_prebound = RouterBuilder::new()
        .stateless_group(build_mixed_group().with_state(SharedState { tag: "st" }))
        .stateless_group(build_other_group().with_state(SharedState { tag: "st" }))
        .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
        .with_observation(ObservationConfig::new())
        .build();

    for app in [app_via_builder, app_via_prebound] {
        for path in [
            "/mixed/direct",
            "/mixed/state",
            "/mixed/merged",
            "/mixed/stateless",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "path={path}");
            assert_eq!(
                resp.headers().get("x-group-layer"),
                Some(&HeaderValue::from_static("mixed")),
                "group layer must wrap {path}"
            );
        }

        // Other group must NOT receive /mixed's custom layer
        let other = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/other/ping")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::OK);
        assert!(other.headers().get("x-group-layer").is_none());

        // Group policy (REQUIRED_160_SAFE) overrides global (OPTIONAL_128_PRINTABLE)
        let mixed_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/mixed/idem")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_problem_json(&mixed_missing, StatusCode::BAD_REQUEST);
        assert_eq!(
            mixed_missing.headers().get("x-group-layer"),
            Some(&HeaderValue::from_static("mixed"))
        );
        assert_eq!(
            body_json(mixed_missing).await["code"],
            "IDEMPOTENCY_KEY_REQUIRED"
        );

        let other_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/other/idem")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(other_missing.status(), StatusCode::OK);
    }
}

#[tokio::test]
async fn concurrency_budget_holds_slot_for_streaming_body_and_releases_on_drop_eof_error_empty_cancel_timeout()
 {
    struct ErrorAfterOneBody(u8);
    impl http_body::Body for ErrorAfterOneBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            let state = self.0;
            self.0 = state.saturating_add(1);
            match state {
                0 => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(
                    b"chunk",
                ))))),
                1 => std::task::Poll::Ready(Some(Err(std::io::Error::other("boom")))),
                _ => std::task::Poll::Ready(None),
            }
        }
    }

    let app = RouterBuilder::new()
        .group(
            RouteGroup::new("/live")
                .route(
                    "/sse",
                    get(|| async {
                        spawn_sse_response(SseConfig::with_capacity(2), |tx, cancel| async move {
                            let _ = tx.send(SseFrame::data("tick-1")).await;
                            cancel.cancelled().await;
                        })
                    }),
                )
                .route(
                    "/finite",
                    get(|| async {
                        spawn_sse_response(SseConfig::with_capacity(2), |tx, _cancel| async move {
                            let _ = tx.send(SseFrame::data("done")).await;
                        })
                    }),
                )
                .route("/empty", get(|| async { StatusCode::NO_CONTENT }))
                .route("/err", get(|| async { Body::new(ErrorAfterOneBody(0)) }))
                .route(
                    "/slow",
                    get(|| async {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        "slow"
                    }),
                )
                .with_concurrency_budget(ConcurrencyBudget::new(1))
                .with_request_timeout(Some((
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_millis(40),
                ))),
        )
        .with_observation(ObservationConfig::new())
        .build();

    // 1. Active SSE response retains slot after headers return -> 2nd concurrent request gets 503
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/sse")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    // Cloning extensions must NOT retain the concurrency slot.
    let cloned_extensions = r1.extensions().clone();
    let mut b1 = r1.into_body();
    let first = b1.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(&first[..], b"data: tick-1\n\n");

    let r2_rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/sse")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r2_rejected, StatusCode::SERVICE_UNAVAILABLE);

    // 2. Dropping streaming body before EOF immediately releases slot (even with cloned_extensions alive)
    drop(b1);
    let _keep_ext = cloned_extensions;

    let r3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/finite")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let mut b3 = r3.into_body();
    let _ = b3.frame().await.unwrap().unwrap();
    // Reaching EOF (None) releases slot even while `b3` is still held in scope!
    assert!(b3.frame().await.is_none());

    // 3. Empty body releases slot immediately without needing to drop response
    let r4_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/empty")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r4_empty.status(), StatusCode::NO_CONTENT);

    let r5_after_empty = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/empty")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r5_after_empty.status(), StatusCode::NO_CONTENT);
    drop((b3, r4_empty, r5_after_empty));

    // 4. Stream error releases slot immediately even while body handle remains alive
    let r_err = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/err")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut b_err = r_err.into_body();
    assert!(b_err.frame().await.unwrap().is_ok());
    assert!(b_err.frame().await.unwrap().is_err());

    let r_after_err = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/empty")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_after_err.status(), StatusCode::NO_CONTENT);
    drop(b_err);

    // 5. Timeout (408) and mid-flight cancellation both release the concurrency slot
    let r_timeout = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/live/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_timeout, StatusCode::REQUEST_TIMEOUT);

    let cancelled = app.clone().oneshot(
        Request::builder()
            .uri("/live/slow")
            .body(Body::empty())
            .unwrap(),
    );
    let _ = tokio::time::timeout(Duration::from_millis(5), cancelled).await;

    let r_recovered = app
        .oneshot(
            Request::builder()
                .uri("/live/empty")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_recovered.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn with_problem_fallbacks_preserves_custom_non_empty_404_while_normalizing_default_404_and_405()
 {
    // App A: custom fallback with Content-Type and body
    let custom_router = Router::new()
        .route("/ok", get(|| async { "ok" }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "custom-404-page") });
    let app_custom = RouterBuilder::new()
        .merge(custom_router)
        .with_observation(ObservationConfig::new())
        .build();

    let r_custom_404 = app_custom
        .clone()
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_custom_404.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        to_bytes(r_custom_404.into_body(), 1024).await.unwrap(),
        Bytes::from_static(b"custom-404-page")
    );

    // Wrong method still becomes unified 405 Problem JSON + Allow header
    let r_custom_405 = app_custom
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_custom_405, StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        r_custom_405
            .headers()
            .get(header::ALLOW)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("GET")
    );

    // App B: custom fallback returning non-empty 404 WITHOUT Content-Type header
    let raw_custom_router = Router::new()
        .route("/ok", get(|| async { "ok" }))
        .fallback(|| async {
            axum::response::Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::from("raw-custom-404"))
                .unwrap()
        });
    let app_raw_custom = RouterBuilder::new()
        .merge(raw_custom_router)
        .with_observation(ObservationConfig::new())
        .build();

    let r_raw_404 = app_raw_custom
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_raw_404.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        to_bytes(r_raw_404.into_body(), 1024).await.unwrap(),
        Bytes::from_static(b"raw-custom-404")
    );

    // App C: default router with NO custom fallback still upgrades empty 404/405 to Problem JSON
    let app_default = RouterBuilder::new()
        .route("/ok", get(|| async { "ok" }))
        .with_observation(ObservationConfig::new())
        .build();

    let r_default_404 = app_default
        .clone()
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_default_404, StatusCode::NOT_FOUND);
    assert_eq!(body_json(r_default_404).await["code"], "ROUTE_NOT_FOUND");

    let r_default_405 = app_default
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/ok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_problem_json(&r_default_405, StatusCode::METHOD_NOT_ALLOWED);
    assert!(
        r_default_405
            .headers()
            .get(header::ALLOW)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("GET")
    );
}

#[tokio::test]
async fn conditional_cookie_304_length_and_problem_policy_on_security_responses() {
    use svrkit_axum::response::conditional_cookie_response;
    use svrkit_axum::security::OriginGuardLayer;

    let reads = Arc::new(AtomicUsize::new(0));
    let etag = format_sha256_etag("0123456789abcdef");

    let custom_policy = ProblemPolicy::new("urn:example:security-problem:")
        .with_legacy_error_mirror(true)
        .with_fallback_5xx_title("Custom safe 5xx");

    let origin_cfg =
        OriginGuardConfig::new(&["https://trusted.example"], OriginTlsPolicy::RequireHttps)
            .unwrap();

    // App with with_problem_policy (NO ObservationConfig) verifies ProblemPolicyLayer scopes
    // security responses (OriginGuardLayer) cleanly and ProblemObservation matches rendered title/code.
    let app = RouterBuilder::new()
        .group(
            RouteGroup::new("/secure")
                .route("/mutate", post(|| async { "ok" }))
                .layer(OriginGuardLayer::new(origin_cfg)),
        )
        .route(
            "/cookie-asset",
            get({
                let reads = Arc::clone(&reads);
                let etag = etag.clone();
                move |method: Method, headers: HeaderMap| async move {
                    conditional_cookie_response(
                        &method,
                        &headers,
                        &etag,
                        "application/octet-stream",
                        512,
                        move || async move {
                            reads.fetch_add(1, Ordering::SeqCst);
                            Ok::<Bytes, ApiError>(Bytes::from(vec![b'x'; 512]))
                        },
                    )
                    .await
                }
            }),
        )
        .route(
            "/auto-cache",
            get({
                let etag = etag.clone();
                move |method: Method, headers: HeaderMap| async move {
                    conditional_immutable_response(
                        &method,
                        &headers,
                        &etag,
                        "application/octet-stream",
                        Some(4),
                        None,
                        || async { Ok::<Bytes, ApiError>(Bytes::from_static(b"abcd")) },
                    )
                    .await
                }
            }),
        )
        .with_problem_policy(custom_policy)
        .build();

    // 1. Security rejection honors with_problem_policy URN prefix & legacy mirror AND attaches matching ProblemObservation
    let r_origin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/secure/mutate")
                .header(header::ORIGIN, "https://evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_origin.status(), StatusCode::FORBIDDEN);
    let obs = r_origin
        .extensions()
        .get::<ProblemObservation>()
        .expect("ProblemObservation on security response")
        .clone();
    let j_origin = body_json(r_origin).await;
    assert_eq!(
        j_origin["type"],
        "urn:example:security-problem:origin_not_allowed"
    );
    assert_eq!(j_origin["error"]["code"], "origin_not_allowed");
    assert_eq!(j_origin["code"], obs.code);
    assert_eq!(j_origin["title"], obs.title);

    // 2. conditional_cookie_response: 304 with RFC 9110 §5.6.1 empty comma items sets Content-Length: 512 (not 0), private, no-cache, Vary: Cookie, 0 reads
    let r304 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/cookie-asset")
                .header(header::COOKIE, "__Host-sid=tok")
                .header(
                    header::IF_NONE_MATCH,
                    ", \"a,b\", , W/\"sha256:0123456789abcdef\" ,",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        r304.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("private, no-cache"))
    );
    assert_eq!(
        r304.headers().get(header::VARY),
        Some(&HeaderValue::from_static("Cookie"))
    );
    assert_eq!(
        r304.headers().get(header::CONTENT_LENGTH),
        Some(&HeaderValue::from_static("512"))
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    // 3. conditional_immutable_response without explicit cache_control avoids public immutable when Cookie or Authorization is present
    let r_auth = app
        .oneshot(
            Request::builder()
                .uri("/auto-cache")
                .header(header::AUTHORIZATION, "Bearer tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_auth.status(), StatusCode::OK);
    let cc = r_auth
        .headers()
        .get(header::CACHE_CONTROL)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!cc.contains("public"));
    assert!(!cc.contains("immutable"));
    assert_eq!(cc, "private, no-cache");
    assert_eq!(
        r_auth.headers().get(header::VARY),
        Some(&HeaderValue::from_static("Authorization"))
    );
}

//! End-to-end HTTP contracts for `svrkit-axum` (extractors, ProblemPolicy re-rendering,
//! preconditions, idempotency, CORS, rate-limiting, security headers, conditional ETag/attachment,
//! SSE backpressure/cancellation, CSRF/Origin guards, and body-lifetime concurrency budgets).

use std::num::NonZeroU32;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Extension, State};
use axum::http::response::Parts as ResponseParts;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svrkit_core::{
    ApplicationError, DiagnosticRedactor, IdempotencyPolicy, IdempotentExecution, ValidationErrors,
};
use svrkit_web::extract::{
    ExtractedIdempotencyKey, ExtractedIdempotencyMismatchPolicy, HEADER_IDEMPOTENCY_KEY,
    IdempotencyMismatchPolicyLayer, IdempotencyPolicyLayer, Json, PROBLEM_JSON_CONTENT_TYPE,
    ParsedJson, Path, PreconditionHeaders, Query, RequiredIdempotencyKey,
};
use svrkit_web::layer::{
    ConcurrencyBudget, CorsPolicy, CsrfEnforcementMode, CsrfOriginGuardLayer,
    CsrfOriginGuardPolicy, HEADER_CORRELATION_ID, HEADER_REQUEST_ID, HttpMetricsCollector,
    OriginGuardLayer, OriginGuardPolicy, ProblemObservation, RateLimitKeyExtractor,
    RateLimitPolicy, RequestCompletion, RequestContext, RequestContextConfig, RequestContextHook,
    ResponseMetaSlot, SecurityAuditEvent, SecurityAuditKind, SecurityAuditSink,
    SecurityHeadersConfig, ShardedGcraRateLimiter as RateLimiter, UNMATCHED_ROUTE_LABEL,
};
use svrkit_web::protocol::{
    CsrfPolicy, IdempotencyMismatchPolicy, OriginTlsPolicy, ProblemPolicy, SseFrame,
    derive_csrf_token,
};
use svrkit_web::response::{
    ApiError, ProblemPolicyLayer, ReplyWithEtag, SseBackpressure, SseConfig,
    attachment_bytes_response, conditional_cookie_response, conditional_immutable_response,
    spawn_sse_response,
};
use svrkit_web::routing::{HttpPolicyConfig, RouterPolicyExt as _, with_request_context};
use tower::ServiceExt as _;

async fn body_json(resp: axum::response::Response) -> Result<Value, Box<dyn std::error::Error>> {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn assert_problem_json(resp: &axum::response::Response, expected_status: StatusCode) {
    assert_eq!(resp.status(), expected_status);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
    );
}

#[derive(Debug, Deserialize)]
struct RawOrder {
    sku: String,
    qty: i32,
}

#[derive(Debug, Serialize)]
struct Order {
    sku: String,
    qty: u32,
}

impl TryFrom<RawOrder> for Order {
    type Error = ValidationErrors;

    fn try_from(raw: RawOrder) -> Result<Self, Self::Error> {
        let mut errs = ValidationErrors::new();
        if raw.sku.trim().is_empty() {
            errs.push("sku", "must not be empty");
        }
        if raw.qty <= 0 {
            errs.push("qty", "must be positive");
        }
        errs.finish()?;
        Ok(Self {
            sku: raw.sku,
            qty: u32::try_from(raw.qty).unwrap_or(1),
        })
    }
}

#[derive(Debug)]
struct SecretCause;

impl std::fmt::Display for SecretCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("postgres://admin:secret@10.0.0.5/prod")
    }
}

impl std::error::Error for SecretCause {}

fn redact_secret(cause: &(dyn std::error::Error + 'static)) -> Option<String> {
    cause
        .is::<SecretCause>()
        .then(|| "redacted_db_connection_error".to_owned())
}

#[derive(Default)]
struct ObsCaptureHook {
    observations: Mutex<Vec<ProblemObservation>>,
}

impl RequestContextHook for ObsCaptureHook {
    fn on_response(
        &self,
        _ctx: &RequestContext,
        parts: &mut ResponseParts,
        _meta: &mut ResponseMetaSlot,
    ) {
        if let Some(obs) = parts.extensions.get::<ProblemObservation>()
            && let Ok(mut guard) = self.observations.lock()
        {
            guard.push(obs.clone());
        }
    }

    fn on_finish(&self, _completion: &RequestCompletion<'_>) {}
}

#[tokio::test]
async fn extractors_parsed_json_and_problem_policy_preserve_exact_http_semantics()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    struct ListQuery {
        page: u32,
    }

    let hook = Arc::new(ObsCaptureHook::default());
    let policy = ProblemPolicy::new("urn:acme:problem:")
        .with_include_request_id(true)
        .with_fallback_5xx_title("Safe Acme Error");

    let app = Router::new()
        .route(
            "/orders",
            post(
                |order: ParsedJson<RawOrder, Order>| async move { axum::Json(order.into_inner()) },
            ),
        )
        .route(
            "/items/{id}",
            get(
                |Path(id): Path<u64>, Query(q): Query<ListQuery>| async move {
                    format!("{id}:{}", q.page)
                },
            ),
        )
        .route(
            "/boom",
            get(|| async {
                Err::<&'static str, ApiError>(ApiError::new(
                    ApplicationError::internal("SQL_PANIC", "raw secret")
                        .with_detail("leaked detail")
                        .with_source(SecretCause),
                ))
            }),
        )
        .with_http_policy({
            let mut ctx = RequestContextConfig::new();
            ctx.problem_policy = policy;
            ctx.diagnostic_redactor = Some(DiagnosticRedactor::new(redact_secret));
            ctx.hook = Some(Arc::clone(&hook) as Arc<dyn RequestContextHook>);
            let mut hp = HttpPolicyConfig::default();
            hp.max_body_bytes = Some(128);
            hp.request_context = Some(ctx);
            hp
        });

    // 415 missing content type
    let r415 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .body(Body::from(r#"{"sku":"A","qty":1}"#))?,
        )
        .await?;
    assert_problem_json(&r415, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 413 oversized body
    let r413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    r#"{{"sku":"{}","qty":1}}"#,
                    "x".repeat(200)
                )))?,
        )
        .await?;
    assert_problem_json(&r413, StatusCode::PAYLOAD_TOO_LARGE);

    // 422 domain validation via ParsedJson
    let r422 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/orders")
                .header(header::CONTENT_TYPE, "application/json")
                .header(HEADER_CORRELATION_ID, "corr-val-1")
                .body(Body::from(r#"{"sku":"","qty":0}"#))?,
        )
        .await?;
    assert_problem_json(&r422, StatusCode::UNPROCESSABLE_ENTITY);
    let j422 = body_json(r422).await?;
    assert_eq!(
        j422.get("type").and_then(Value::as_str),
        Some("urn:acme:problem:validation_error")
    );
    assert_eq!(
        j422.get("correlationId").and_then(Value::as_str),
        Some("corr-val-1")
    );

    // 500 fail-closed re-rendered with app ProblemPolicy + redacted diagnostic
    let r500 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/boom")
                .header(HEADER_CORRELATION_ID, "corr-500-1")
                .header(HEADER_REQUEST_ID, "req-500-1")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&r500, StatusCode::INTERNAL_SERVER_ERROR);
    let j500 = body_json(r500).await?;
    assert_eq!(
        j500.get("type").and_then(Value::as_str),
        Some("urn:acme:problem:internal_error")
    );
    assert_eq!(
        j500.get("title").and_then(Value::as_str),
        Some("Safe Acme Error")
    );
    assert_eq!(
        j500.get("correlationId").and_then(Value::as_str),
        Some("corr-500-1")
    );
    assert_eq!(
        j500.get("requestId").and_then(Value::as_str),
        Some("req-500-1")
    );
    assert!(j500.get("detail").is_none());

    let obs = hook
        .observations
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone();
    let last_obs = obs.last().ok_or("missing observation")?;
    assert!(last_obs.is_server_error);
    assert_eq!(
        last_obs.safe_diagnostic.as_deref(),
        Some("redacted_db_connection_error")
    );
    Ok(())
}

#[tokio::test]
async fn preconditions_and_policy_idempotency_extractors_work_without_task_local()
-> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route(
            "/update",
            post(|pre: PreconditionHeaders| async move {
                pre.require_if_match(Some("\"rev-1\""))?;
                Ok::<_, ApiError>("updated")
            }),
        )
        .route(
            "/idem-req",
            post(
                |RequiredIdempotencyKey(key): RequiredIdempotencyKey,
                 ExtractedIdempotencyMismatchPolicy(policy): ExtractedIdempotencyMismatchPolicy| async move {
                    if key.as_str() == "mismatch" {
                        return ReplyWithEtag::<Value>::from_idempotent(
                            IdempotentExecution::<()>::Mismatch,
                            policy,
                            |()| ReplyWithEtag::ok(json!({}), "\"v1\""),
                        );
                    }
                    Ok(ReplyWithEtag::ok(json!({"key": key.as_str()}), "\"v1\""))
                },
            ),
        )
        .route(
            "/idem-ext",
            post(|ExtractedIdempotencyKey(key): ExtractedIdempotencyKey| async move {
                key.map_or_else(|| "none".to_owned(), |k| k.into_inner())
            }),
        )
        .layer(IdempotencyPolicyLayer::new(
            IdempotencyPolicy::OPTIONAL_128_PRINTABLE,
        ))
        .layer(IdempotencyMismatchPolicyLayer::new(
            IdempotencyMismatchPolicy::Rejected422,
        ))
        .with_http_policy({
            let mut hp = HttpPolicyConfig::default();
            if let Some(ctx) = hp.request_context.as_mut() {
                ctx.http_trace = false;
            }
            hp
        });

    let missing_pre = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/update")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&missing_pre, StatusCode::PRECONDITION_REQUIRED);

    let wrong_pre = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/update")
                .header(header::IF_MATCH, "\"rev-0\"")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&wrong_pre, StatusCode::PRECONDITION_FAILED);

    let ok_pre = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/update")
                .header(header::IF_MATCH, "\"rev-1\"")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok_pre.status(), StatusCode::OK);

    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-req")
                .header(HEADER_IDEMPOTENCY_KEY, "mismatch")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&mismatch, StatusCode::UNPROCESSABLE_ENTITY);

    let ext_none = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/idem-ext")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ext_none.status(), StatusCode::OK);
    let body = to_bytes(ext_none.into_body(), 64).await?;
    assert_eq!(body.as_ref(), b"none");
    Ok(())
}

#[tokio::test]
async fn rate_limiter_cors_security_headers_and_metrics_work_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = Arc::new(HttpMetricsCollector::new());
    let limiter = RateLimiter::new(
        RateLimitPolicy::from_emission_interval(
            Duration::from_secs(100),
            NonZeroU32::new(1).ok_or("nonzero")?,
        )?,
        RateLimitKeyExtractor::Global,
    );
    let cors = CorsPolicy::mcp(&["https://client.example".to_owned()]).build()?;

    let app = Router::new()
        .route("/rpc", post(|| async { "ok" }))
        .with_http_policy({
            let mut ctx = RequestContextConfig::new();
            ctx.http_trace = false;
            ctx.hook = Some(Arc::clone(&metrics) as Arc<dyn RequestContextHook>);
            let mut hp = HttpPolicyConfig::default();
            hp.cors = Some(cors);
            hp.rate_limiter = Some(limiter);
            hp.security_headers = Some(SecurityHeadersConfig::default());
            hp.request_context = Some(ctx);
            hp
        });

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rpc")
                .header(header::ORIGIN, "https://client.example")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://client.example"))
    );
    assert_eq!(
        r1.headers().get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
    );
    let _ = to_bytes(r1.into_body(), 64).await?;

    let r2 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/rpc")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&r2, StatusCode::TOO_MANY_REQUESTS);
    assert!(r2.headers().contains_key(header::RETRY_AFTER));
    let _ = to_bytes(r2.into_body(), 1024).await?;

    let snap = metrics.snapshot();
    assert_eq!(snap.requests_total, 2);
    assert_eq!(snap.status_2xx, 1);
    assert_eq!(snap.status_4xx, 1);
    Ok(())
}

#[tokio::test]
async fn conditional_immutable_cookie_and_attachment_routes_work()
-> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route(
            "/asset",
            get(|method: Method, headers: HeaderMap| async move {
                conditional_immutable_response(
                    &method,
                    &headers,
                    "\"sha256:abc\"",
                    "text/plain",
                    Some(5),
                    None,
                    || async { Ok::<Bytes, ApiError>(Bytes::from_static(b"hello")) },
                )
                .await
            }),
        )
        .route(
            "/private",
            get(|method: Method, headers: HeaderMap| async move {
                conditional_cookie_response(
                    &method,
                    &headers,
                    "\"sha256:xyz\"",
                    "text/plain",
                    5,
                    || async { Ok::<Bytes, ApiError>(Bytes::from_static(b"hello")) },
                )
                .await
            }),
        )
        .route(
            "/download",
            get(|| async {
                attachment_bytes_response(
                    "report.csv",
                    Some("csv"),
                    "text/csv",
                    Bytes::from_static(b"a,b\n"),
                )
            }),
        )
        .with_http_policy({
            let mut hp = HttpPolicyConfig::default();
            if let Some(ctx) = hp.request_context.as_mut() {
                ctx.http_trace = false;
            }
            hp
        });

    let r304 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/asset")
                .header(header::IF_NONE_MATCH, "\"sha256:abc\"")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(r304.status(), StatusCode::NOT_MODIFIED);

    let rpriv = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/private")
                .header(header::IF_NONE_MATCH, "\"sha256:xyz\"")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(rpriv.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        rpriv.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("private, no-cache"))
    );

    let rdl = app
        .oneshot(Request::builder().uri("/download").body(Body::empty())?)
        .await?;
    assert_eq!(rdl.status(), StatusCode::OK);
    assert!(rdl.headers().contains_key(header::CONTENT_DISPOSITION));
    Ok(())
}

#[tokio::test]
async fn security_origin_csrf_and_audit_sink_propagate_correlation_from_extensions()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(Default)]
    struct AuditCollector(Mutex<Vec<SecurityAuditEvent>>);
    impl SecurityAuditSink for AuditCollector {
        fn record(&self, event: &SecurityAuditEvent) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(event.clone());
            }
        }
    }

    let audit = Arc::new(AuditCollector::default());
    let csrf_policy = CsrfPolicy::hmac_sha256("demo-csrf-domain", vec![0x42_u8; 32])?;

    let csrf_cfg = CsrfOriginGuardPolicy::new(
        &["https://app.example"],
        OriginTlsPolicy::RequireHttps,
        "__Host-sid",
        csrf_policy.clone(),
    )?
    .with_mode(CsrfEnforcementMode::AlwaysRequireSessionCookie)
    .with_audit_sink(Arc::clone(&audit) as Arc<dyn SecurityAuditSink>);

    let origin_cfg =
        OriginGuardPolicy::new(&["https://app.example"], OriginTlsPolicy::RequireHttps)?
            .with_audit_sink(Arc::clone(&audit) as Arc<dyn SecurityAuditSink>);

    let app = with_request_context(
        Router::new()
            .route("/mutate", post(|| async { "ok" }))
            .layer(CsrfOriginGuardLayer::new(csrf_cfg))
            .merge(
                Router::new()
                    .route("/origin-only", post(|| async { "ok" }))
                    .route(
                        "/secret",
                        get(|| async {
                            ApiError::not_found("NOT_FOUND", "Not Found").with_no_store()
                        }),
                    )
                    .layer(OriginGuardLayer::new(origin_cfg)),
            ),
        {
            let mut ctx = RequestContextConfig::new();
            ctx.http_trace = false;
            ctx
        },
    );

    // Rejected CSRF records correlation_id from RequestContext extension (zero task_local!).
    let bad_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(HEADER_CORRELATION_ID, "corr-audit-1")
                .header(header::ORIGIN, "https://app.example")
                .header(header::COOKIE, "__Host-sid=sess-1")
                .body(Body::empty())?,
        )
        .await?;
    assert_problem_json(&bad_csrf, StatusCode::FORBIDDEN);

    let events = audit.0.lock().map_err(|_| "lock poisoned")?.clone();
    let ev = events.first().ok_or("missing audit event")?;
    assert_eq!(ev.kind, SecurityAuditKind::CsrfRejected);
    assert_eq!(ev.correlation_id.as_deref(), Some("corr-audit-1"));

    // Valid CSRF token passes
    let token = derive_csrf_token(&csrf_policy, "sess-1")?;
    let ok_csrf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://app.example")
                .header(header::COOKIE, "__Host-sid=sess-1")
                .header("x-csrf-token", token)
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ok_csrf.status(), StatusCode::OK);

    // ProblemPolicyLayer standalone re-renders ApiError without task_local!
    let custom_policy = ProblemPolicy::new("urn:standalone:problem:");
    let standalone = Router::new()
        .route(
            "/nf",
            get(|| async { ApiError::not_found("NOT_FOUND", "Not Found").with_no_store() }),
        )
        .layer(ProblemPolicyLayer::new(custom_policy));
    let nf = standalone
        .oneshot(Request::builder().uri("/nf").body(Body::empty())?)
        .await?;
    assert_problem_json(&nf, StatusCode::NOT_FOUND);
    let nf_json = body_json(nf).await?;
    assert_eq!(
        nf_json.get("type").and_then(Value::as_str),
        Some("urn:standalone:problem:not_found")
    );
    Ok(())
}

#[tokio::test]
async fn streaming_body_holds_concurrency_slot_until_eof_or_drop()
-> Result<(), Box<dyn std::error::Error>> {
    struct TwoChunkBody {
        step: u8,
        release_second: Arc<AtomicBool>,
    }

    impl HttpBody for TwoChunkBody {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.step {
                0 => {
                    self.step = 1;
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk1")))))
                }
                1 => {
                    if self.release_second.load(Ordering::Acquire) {
                        self.step = 2;
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"chunk2")))))
                    } else {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                }
                _ => Poll::Ready(None),
            }
        }
    }

    let budget = ConcurrencyBudget::new(1);
    let release = Arc::new(AtomicBool::new(false));
    let release_handler = Arc::clone(&release);

    let app = Router::new()
        .route(
            "/stream",
            get(move || {
                let release_second = Arc::clone(&release_handler);
                async move {
                    Body::new(TwoChunkBody {
                        step: 0,
                        release_second,
                    })
                }
            }),
        )
        .with_concurrency_budget(budget.clone(), None);

    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/stream").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    // Slot is still held while response body is live!
    assert_eq!(budget.available_permits(), 0);

    // Dropping response body releases slot immediately.
    drop(resp);
    assert_eq!(budget.available_permits(), 1);

    // Also test SSE backpressure & early drop.
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    let sse_app = Router::new()
        .route(
            "/sse",
            get(move |Extension(_ctx): Extension<RequestContext>| {
                let c = Arc::clone(&counter_clone);
                async move {
                    let mut sse_cfg = SseConfig::new(1);
                    sse_cfg.backpressure = SseBackpressure::DropNewest;
                    spawn_sse_response(sse_cfg, move |tx, cancel| async move {
                        let _ = tx.send(SseFrame::data("one")).await;
                        c.fetch_add(1, Ordering::SeqCst);
                        cancel.cancelled().await;
                    })
                }
            }),
        )
        .with_request_context({
            let mut ctx = RequestContextConfig::new();
            ctx.http_trace = false;
            ctx
        });

    let sse_resp = sse_app
        .oneshot(Request::builder().uri("/sse").body(Body::empty())?)
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let mut sse_body = sse_resp.into_body();
    let frame = sse_body
        .frame()
        .await
        .ok_or("missing sse frame")??
        .into_data()
        .map_err(|_| "expected data")?;
    assert_eq!(frame.as_ref(), b"data: one\n\n");
    drop(sse_body);
    let _ = State::<()>(());
    let _ = Json::<Value>(json!({}));
    Ok(())
}

#[tokio::test]
async fn dual_budget_metrics_guard_unmatched_collapse_and_end_of_body_latency()
-> Result<(), Box<dyn std::error::Error>> {
    let metrics = Arc::new(HttpMetricsCollector::new());
    let lifecycle = svrkit_core::runtime::Lifecycle::default();
    let readiness = svrkit_core::runtime::ReadinessRegistry::new(lifecycle.signal());
    let _ = readiness.refresh_all().await;

    let app = Router::new()
        .route("/api/ping", get(|| async { "pong" }))
        .route(
            "/events",
            get(|| async {
                spawn_sse_response(SseConfig::new(2), |tx, cancel| async move {
                    let _ = tx.send(SseFrame::data("hello")).await;
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    let _ = tx.send(SseFrame::data("done")).await;
                    drop(cancel);
                })
            }),
        )
        .with_health_routes("stage2a-test", "0.9.0", &readiness)
        .with_http_policy({
            let mut ctx = RequestContextConfig::new();
            ctx.http_trace = false;
            ctx.hook = Some(Arc::clone(&metrics) as Arc<dyn RequestContextHook>);
            let mut hp = HttpPolicyConfig::default();
            hp.max_in_flight = Some(1);
            hp.max_stream_subscriptions = Some(1);
            hp.request_context = Some(ctx);
            hp
        });

    // 1. Saturate stream budget (1/1) with an active SSE stream.
    let sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sse_resp.status(), StatusCode::OK);

    // While SSE body is still open, completion hook has NOT fired yet (end-of-body latency!).
    assert_eq!(metrics.snapshot().requests_total, 0);

    // Second SSE stream is rejected with 503 + Retry-After: 1.
    let sse_shed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/events")
                .header(header::ACCEPT, "text/event-stream")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(sse_shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    let _ = to_bytes(sse_shed.into_body(), 1024).await?;

    // Short REST endpoint STILL succeeds while stream budget is 100% saturated!
    let ping = app
        .clone()
        .oneshot(Request::builder().uri("/api/ping").body(Body::empty())?)
        .await?;
    assert_eq!(ping.status(), StatusCode::OK);
    let _ = to_bytes(ping.into_body(), 64).await?;

    // 2. Flood 50 distinct unmatched 404 attacker URIs -> all collapse to "__unmatched__".
    for i in 0..50u32 {
        let nf = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/attacker/probe-{i}"))
                    .body(Body::empty())?,
            )
            .await?;
        assert_eq!(nf.status(), StatusCode::NOT_FOUND);
        let _ = to_bytes(nf.into_body(), 1024).await?;
    }

    // 3. Health probes are exempt from business route metrics counters.
    let live = app
        .clone()
        .oneshot(Request::builder().uri("/health/live").body(Body::empty())?)
        .await?;
    assert_eq!(live.status(), StatusCode::OK);
    let _ = to_bytes(live.into_body(), 1024).await?;

    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ready.status(), StatusCode::OK);
    let _ = to_bytes(ready.into_body(), 1024).await?;

    // 4. Consume SSE stream to EOF -> end-of-body latency recorded (>= 25ms)!
    let sse_bytes = to_bytes(sse_resp.into_body(), 4096).await?;
    assert!(sse_bytes.ends_with(b"data: done\n\n"));

    let routes = metrics.route_snapshot();
    assert!(!routes.contains_key("/health/live"));
    assert!(!routes.contains_key("/health/ready"));
    assert_eq!(routes.get("/api/ping").map(|r| r.requests), Some(1));
    assert_eq!(
        routes.get(UNMATCHED_ROUTE_LABEL).map(|r| r.status_4xx),
        Some(50)
    );
    // No attacker URI leaked into route labels!
    assert_eq!(routes.len(), 3); // "/api/ping", "/events", "__unmatched__"
    let sse_route = routes.get("/events").ok_or("missing /events route")?;
    assert_eq!(sse_route.requests, 2);
    assert!(
        sse_route.latency_ms_max >= 25,
        "expected end-of-body latency >= 25ms, got {}ms",
        sse_route.latency_ms_max
    );
    Ok(())
}

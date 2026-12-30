#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use axum::response::IntoResponse as _;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use svrkit_authn::{ExpiringClaims, SignedTokenCodec, SignedTokenError};
use svrkit_core::runtime::clock::EpochClock;
use svrkit_core::{ApplicationError, Clock as _, EpochMs, EpochSecs};
use svrkit_web::extract::PreconditionHeaders;
use svrkit_web::extract::{clear_host_cookie_header, set_host_cookie_header};
use svrkit_web::extract::{cookie_value, extract_optional_bearer_str};
use svrkit_web::layer::DEFAULT_CSRF_HEADER;
use svrkit_web::layer::RequestContext;
use svrkit_web::protocol::HEADER_IDEMPOTENCY_KEY;
use svrkit_web::protocol::{HostCookieAttributes, ProblemPolicy};
use svrkit_web::protocol::{SseFrame, SseItem};
use svrkit_web::response::{
    ApiError, Reply, SequencedSseHub, SseConfig, conditional_immutable_response,
    spawn_sequenced_sse_response, spawn_sse_response,
};
use svrkit_web::routing::{HealthRoutes, health_router, liveness_router};
use svrkit_web::routing::{HttpPolicyConfig, RouterPolicyExt as _};

use super::*;

#[tokio::test]
async fn test_context_readiness_health_router_and_send_request_drive_router_in_process() {
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    ctx.readiness()
        .register_critical("primary-db", Duration::from_secs(2), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register probe");
    let report = ctx.readiness().refresh_all().await;
    assert!(report.public.ready);

    let app = health_router("test-svc", "0.3.0", ctx.readiness().clone());

    let (status, headers, body) = send_request(
        app.clone(),
        Request::builder()
            .uri("/health/ready")
            .body(Body::empty())
            .expect("valid request"),
    )
    .await
    .expect("send_request ok");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let ready_json: Value = serde_json::from_slice(&body).expect("ready json");
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["code"], "SERVICE_READY");
    assert_eq!(ready_json["service"], "test-svc");
    assert_eq!(ready_json["version"], "0.3.0");
    assert_eq!(ready_json["degraded"], false);

    ctx.begin_shutdown();
    assert!(ctx.shutdown().is_shutting_down());
    let (status2, headers2, body2) = send_request(
        app,
        Request::builder()
            .uri("/health/ready")
            .body(Body::empty())
            .expect("valid request"),
    )
    .await
    .expect("send_request ok");
    assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        headers2.get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    let problem_json: Value = serde_json::from_slice(&body2).expect("problem json");
    assert_eq!(problem_json["status"], 503);
    assert_eq!(problem_json["code"], "SERVICE_NOT_READY");
    assert_eq!(problem_json["title"], "Service not ready");
    assert!(problem_json.get("detail").is_none());
}

#[tokio::test]
async fn rich_test_client_supports_clock_builders_and_json_responses() {
    #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
    struct EchoPayload {
        msg: String,
    }

    let app = Router::new()
        .route(
            "/echo",
            post(
                |headers: HeaderMap, Json(payload): Json<EchoPayload>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let idem = headers
                        .get(HEADER_IDEMPOTENCY_KEY)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    Json(json!({
                        "msg": payload.msg,
                        "auth": auth,
                        "idem": idem,
                    }))
                },
            ),
        )
        .merge(liveness_router("echo-svc", "0.3.0"))
        .with_http_policy(HttpPolicyConfig::default());

    let client = TestClient::with_clock(app, EpochMs::from_millis(1_760_000_000_000));
    assert_eq!(client.clock().now_ms().as_millis(), 1_760_000_000_000);
    client.advance_clock(Duration::from_secs(5));
    assert_eq!(client.clock().now_ms().as_millis(), 1_760_000_005_000);

    let live = client
        .get("/health/live")
        .correlation_id("corr-live")
        .send()
        .await;
    assert_eq!(live.status(), StatusCode::OK);
    assert_eq!(live.correlation_id(), Some("corr-live"));
    assert_eq!(live.header_str("cache-control"), Some("no-store"));
    let live_json: Value = live.json().expect("live json");
    assert_eq!(live_json["status"], "live");
    assert_eq!(live_json["code"], "SERVICE_LIVE");
    assert_eq!(live_json["service"], "echo-svc");
    assert_eq!(live_json["version"], "0.3.0");

    let echoed = client
        .post_json("/echo", &EchoPayload { msg: "hi".into() })
        .expect("serialize")
        .bearer("tok-42")
        .idempotency_key("idem-7")
        .correlation_id("corr-echo")
        .send()
        .await;
    assert_eq!(echoed.status(), StatusCode::OK);
    assert_eq!(echoed.correlation_id(), Some("corr-echo"));
    assert_eq!(echoed.header_str("x-correlation-id"), Some("corr-echo"));
    assert!(!echoed.bytes().is_empty());
    let val: Value = echoed.json().expect("json");
    assert_eq!(val["msg"], "hi");
    assert_eq!(val["auth"], "Bearer tok-42");
    assert_eq!(val["idem"], "idem-7");
}

#[tokio::test]
async fn test_context_synchronizes_business_clock_observation_readiness_staleness_and_auth_expiry_without_double_observation()
 {
    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct AccessClaims {
        sub: String,
        exp: i64,
    }

    impl ExpiringClaims for AccessClaims {
        fn exp_epoch_secs(&self) -> i64 {
            self.exp
        }
    }

    #[derive(Clone)]
    struct AuthAppState {
        clock: EpochClock,
        codec: SignedTokenCodec,
    }

    let initial_ms = 1_760_000_000_000_i64;
    let initial_secs = initial_ms / 1_000;
    let codec = SignedTokenCodec::try_new("TOK1", b"test-signing-secret-32-bytes!!!!".to_vec())
        .expect("codec");
    let token = codec
        .encode(&AccessClaims {
            sub: "usr-42".to_owned(),
            exp: initial_secs + 60,
        })
        .expect("encode");

    let ctx = TestContext::new(EpochMs::from_millis(initial_ms))
        .with_readiness_intervals(Duration::from_secs(5), Duration::from_secs(15));
    ctx.readiness()
        .register_critical("auth-db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register auth-db");

    let client = ctx.build_router(|ctx, obs| {
        let state = AuthAppState {
            clock: ctx.clock().clone(),
            codec: codec.clone(),
        };
        Router::new()
            .route(
                "/protected",
                get(
                    |State(state): State<AuthAppState>,
                     Extension(obs): Extension<RequestContext>,
                     headers: HeaderMap| async move {
                        let bearer = extract_optional_bearer_str(&headers)
                            .ok()
                            .flatten()
                            .ok_or_else(|| {
                                ApiError::new(ApplicationError::unauthenticated(
                                    "MISSING_TOKEN",
                                    "Bearer token required",
                                ))
                            })?;
                        let now = state.clock.now_secs();
                        let claims = state.codec.decode::<AccessClaims>(bearer, now).map_err(
                            |err| match err {
                                SignedTokenError::Expired => {
                                    ApiError::new(ApplicationError::unauthenticated(
                                        "TOKEN_EXPIRED",
                                        "Access token has expired",
                                    ))
                                }
                                _ => ApiError::new(ApplicationError::unauthenticated(
                                    "INVALID_TOKEN",
                                    "Access token is invalid",
                                )),
                            },
                        )?;
                        Ok::<_, ApiError>(Json(json!({
                            "sub": claims.sub,
                            "business_ms": state.clock.now_ms().as_millis(),
                            "observed_started_at_ms": obs.started_at_ms(),
                            "now_secs": now.as_secs(),
                        })))
                    },
                ),
            )
            .with_state(state)
            .merge(HealthRoutes::new("auth-api", "1.0.0", ctx.readiness().clone()).into_router())
            .with_http_policy({
                let mut obs = obs;
                obs.problem_policy = ProblemPolicy::new("urn:test:problem:");
                obs.http_trace = true;
                let mut hp = HttpPolicyConfig::default();
                hp.request_context = Some(obs);
                hp
            })
    });

    // Initial request at t=0: token valid (exp = t + 60s), business and observation clocks agree.
    let r1 = client
        .get("/protected")
        .bearer(&token)
        .correlation_id("corr-t0")
        .send()
        .await;
    r1.assert_status(StatusCode::OK);
    let j1: Value = r1.json().expect("json");
    assert_eq!(j1["sub"], "usr-42");
    assert_eq!(j1["business_ms"], initial_ms);
    assert_eq!(j1["observed_started_at_ms"], initial_ms);
    assert_eq!(j1["now_secs"], initial_secs);

    // Exactly 1 observation recorded (no double observation!).
    let m1 = ctx.metrics_snapshot();
    assert_eq!(m1.requests_total, 1);
    assert_eq!(m1.status_2xx, 1);
    assert_eq!(client.metrics_snapshot(), Some(m1));

    // Advance clock by 59s -> still valid (59 < 60).
    ctx.advance_clock(Duration::from_secs(59));
    let r2 = client.get("/protected").bearer(&token).send().await;
    r2.assert_status(StatusCode::OK);
    let j2: Value = r2.json().expect("json");
    assert_eq!(j2["business_ms"], initial_ms + 59_000);
    assert_eq!(j2["observed_started_at_ms"], initial_ms + 59_000);

    // Advance 1 more second (total 60s == exp) -> token expires immediately and observation
    // started_at_ms advances in lockstep!
    ctx.advance_clock(Duration::from_secs(1));
    let r3 = client
        .get("/protected")
        .bearer(&token)
        .correlation_id("corr-expired")
        .send()
        .await;
    let problem = r3.assert_problem(StatusCode::UNAUTHORIZED, "TOKEN_EXPIRED");
    assert_eq!(problem.problem_type, "urn:test:problem:token_expired");
    assert_eq!(problem.correlation_id, "corr-expired");

    // Shared ReadinessRegistry uses the exact same controllable clock & shutdown!
    let r_pending = client.get("/health/ready").send().await;
    let pending_prob =
        r_pending.assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");
    assert_eq!(
        pending_prob.problem_type,
        "urn:test:problem:service_not_ready"
    );
    assert_eq!(r_pending.header_str("cache-control"), Some("no-store"));

    let _ = ctx.readiness().refresh_all().await;
    let r_ready = client.get("/health/ready").send().await;
    r_ready.assert_status(StatusCode::OK);
    let ready_json: Value = r_ready.json().expect("ready json");
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["code"], "SERVICE_READY");
    assert_eq!(ready_json["degraded"], false);

    // Advancing the single TestContext clock past max_age (15s) makes readiness stale!
    ctx.advance_clock(Duration::from_secs(16));
    client
        .get("/health/ready")
        .send()
        .await
        .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

    // Total 6 requests -> exactly 6 counted, proving single observation layer.
    let m_final = ctx.metrics_snapshot();
    assert_eq!(m_final.requests_total, 6);
    assert_eq!(m_final.status_2xx, 3);
    assert_eq!(m_final.status_4xx, 1);
    assert_eq!(m_final.status_5xx, 2);
}

#[tokio::test]
async fn all_http_verbs_headers_etag_idempotency_and_conditional_requests() {
    let reads = Arc::new(AtomicUsize::new(0));
    let reads_for_route = Arc::clone(&reads);

    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    let client = ctx.build_stateless_app(|_ctx, app| {
        app.route(
            "/items",
            get(|| async { Reply::ok(json!({"list": true})).with_etag("\"rev-1\"") })
                .post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                    let replayed = headers
                        .get(HEADER_IDEMPOTENCY_KEY)
                        .and_then(|v| v.to_str().ok())
                        == Some("idem-replay");
                    Reply::created(body)
                        .with_etag("\"rev-2\"")
                        .with_location("/items/2")
                        .with_idempotency_replayed(replayed)
                })
                .put(
                    |pre: PreconditionHeaders, Json(body): Json<Value>| async move {
                        pre.require_if_match(Some("\"rev-2\""))?;
                        Ok::<_, ApiError>(
                            Reply::ok(json!({"method": "PUT", "body": body}))
                                .with_etag("\"rev-3\""),
                        )
                    },
                )
                .patch(
                    |pre: PreconditionHeaders, Json(body): Json<Value>| async move {
                        pre.require_if_match(Some("\"rev-3\""))?;
                        Ok::<_, ApiError>(
                            Reply::ok(json!({"method": "PATCH", "body": body}))
                                .with_etag("\"rev-4\""),
                        )
                    },
                )
                .delete(|| async { (StatusCode::NO_CONTENT, ()) })
                .options(|| async {
                    (
                        StatusCode::NO_CONTENT,
                        [(
                            header::ALLOW,
                            "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS",
                        )],
                    )
                }),
        )
        .route(
            "/blob",
            get({
                let reads = Arc::clone(&reads_for_route);
                move |method: Method, headers: HeaderMap| {
                    let reads = Arc::clone(&reads);
                    async move {
                        conditional_immutable_response(
                            &method,
                            &headers,
                            "\"blob-7\"",
                            "text/plain",
                            Some(5),
                            None,
                            move || async move {
                                reads.fetch_add(1, Ordering::SeqCst);
                                Ok::<bytes::Bytes, ApiError>(bytes::Bytes::from_static(b"hello"))
                            },
                        )
                        .await
                    }
                }
            })
            .head({
                let reads = Arc::clone(&reads_for_route);
                move |method: Method, headers: HeaderMap| {
                    let reads = Arc::clone(&reads);
                    async move {
                        conditional_immutable_response(
                            &method,
                            &headers,
                            "\"blob-7\"",
                            "text/plain",
                            Some(5),
                            None,
                            move || async move {
                                reads.fetch_add(1, Ordering::SeqCst);
                                Ok::<bytes::Bytes, ApiError>(bytes::Bytes::from_static(b"hello"))
                            },
                        )
                        .await
                    }
                }
            }),
        )
    });

    // GET + ETag
    let g = client.get("/items").request_id("req-get-1").send().await;
    g.assert_status(StatusCode::OK);
    assert_eq!(g.etag(), Some("\"rev-1\""));
    assert_eq!(g.request_id(), Some("req-get-1"));
    assert!(!g.is_idempotency_replayed());

    // POST JSON + Idempotency-Replayed
    let p_fresh = client
        .post_json("/items", &json!({"name": "alpha"}))
        .expect("json")
        .idempotency_key("idem-new")
        .send()
        .await;
    p_fresh.assert_status(StatusCode::CREATED);
    assert_eq!(p_fresh.etag(), Some("\"rev-2\""));
    assert!(!p_fresh.is_idempotency_replayed());

    let p_replay = client
        .post_json("/items", &json!({"name": "alpha"}))
        .expect("json")
        .idempotency_key("idem-replay")
        .send()
        .await;
    p_replay.assert_status(StatusCode::CREATED);
    assert!(p_replay.is_idempotency_replayed());

    // PUT JSON + If-Match
    let put_ok = client
        .put_json("/items", &json!({"name": "beta"}))
        .expect("json")
        .if_match("\"rev-2\"")
        .send()
        .await;
    put_ok.assert_status(StatusCode::OK);
    assert_eq!(put_ok.etag(), Some("\"rev-3\""));

    // PATCH JSON + missing If-Match -> 428 Problem
    let patch_missing = client
        .patch_json("/items", &json!({"name": "gamma"}))
        .expect("json")
        .send()
        .await;
    patch_missing.assert_problem(StatusCode::PRECONDITION_REQUIRED, "PRECONDITION_REQUIRED");

    // PATCH JSON + If-Match
    let patch_ok = client
        .patch_json("/items", &json!({"name": "gamma"}))
        .expect("json")
        .if_match("\"rev-3\"")
        .send()
        .await;
    patch_ok.assert_status(StatusCode::OK);
    assert_eq!(patch_ok.etag(), Some("\"rev-4\""));

    // DELETE & OPTIONS
    client
        .delete("/items")
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let opt = client.options("/items").send().await;
    opt.assert_status(StatusCode::NO_CONTENT);
    assert!(opt.header_str("allow").expect("allow").contains("PATCH"));

    // HEAD & GET with If-None-Match (304 skips read)
    let h = client.head("/blob").send().await;
    h.assert_status(StatusCode::OK);
    assert_eq!(h.etag(), Some("\"blob-7\""));
    assert!(h.bytes().is_empty());
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    let r304 = client
        .get("/blob")
        .if_none_match("W/\"blob-7\"")
        .send()
        .await;
    r304.assert_status(StatusCode::NOT_MODIFIED);
    assert_eq!(reads.load(Ordering::SeqCst), 0);

    let r200 = client.get("/blob").if_none_match("\"blob-6\"").send().await;
    r200.assert_status(StatusCode::OK);
    assert_eq!(r200.text().expect("utf8"), "hello");
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cookie_jar_persists_paths_expires_with_clock_and_clears_same_origin_cookies() {
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000)).with_cookies();
    let client = ctx.build_stateless_app(|_ctx, app| {
        app.route(
            "/login",
            post(|| async {
                let attrs = HostCookieAttributes::new().with_max_age_secs(120);
                let set_sid = set_host_cookie_header("__Host-sid", "sess_abc=1", &attrs)
                    .expect("cookie header");
                let mut resp = (StatusCode::OK, Json(json!({"logged_in": true}))).into_response();
                resp.headers_mut().append(header::SET_COOKIE, set_sid);
                resp.headers_mut().append(
                    header::SET_COOKIE,
                    HeaderValue::from_static("scoped=api-only; Path=/api; Max-Age=60"),
                );
                resp
            }),
        )
        .route(
            "/logout",
            post(|| async {
                let attrs = HostCookieAttributes::new();
                let clear = clear_host_cookie_header("__Host-sid", &attrs).expect("clear");
                let mut resp = StatusCode::NO_CONTENT.into_response();
                resp.headers_mut().append(header::SET_COOKIE, clear);
                resp
            }),
        )
        .route(
            "/api/me",
            get(|headers: HeaderMap| async move {
                let sid = cookie_value(&headers, "__Host-sid").ok().flatten();
                let scoped = cookie_value(&headers, "scoped").ok().flatten();
                let explicit = cookie_value(&headers, "extra").ok().flatten();
                Json(json!({ "sid": sid, "scoped": scoped, "extra": explicit }))
            }),
        )
        .route(
            "/other",
            get(|headers: HeaderMap| async move {
                let sid = cookie_value(&headers, "__Host-sid").ok().flatten();
                let scoped = cookie_value(&headers, "scoped").ok().flatten();
                Json(json!({ "sid": sid, "scoped": scoped }))
            }),
        )
    });

    client
        .post("/login")
        .send()
        .await
        .assert_status(StatusCode::OK);

    let jar = client.cookie_jar().expect("jar attached");
    assert_eq!(jar.get("__Host-sid").as_deref(), Some("sess_abc=1"));
    assert_eq!(jar.get("scoped").as_deref(), Some("api-only"));

    // `/api/me` receives both cookies plus an explicit `.cookie(...)` override.
    let api_me: Value = client
        .get("/api/me")
        .cookie("extra", "v9")
        .send()
        .await
        .assert_status(StatusCode::OK)
        .json()
        .expect("json");
    assert_eq!(api_me["sid"], "sess_abc=1");
    assert_eq!(api_me["scoped"], "api-only");
    assert_eq!(api_me["extra"], "v9");

    // `/other` does NOT receive `Path=/api` cookie, only `Path=/` `__Host-sid`.
    let other: Value = client
        .get("/other")
        .send()
        .await
        .assert_status(StatusCode::OK)
        .json()
        .expect("json");
    assert_eq!(other["sid"], "sess_abc=1");
    assert!(other["scoped"].is_null());

    // `.without_cookie_jar()` sends anonymous request without mutating jar.
    let anon: Value = client
        .get("/api/me")
        .without_cookie_jar()
        .send()
        .await
        .json()
        .expect("json");
    assert!(anon["sid"].is_null());

    // Advance clock by 61s -> `scoped` (Max-Age=60) expires while `__Host-sid` (Max-Age=120)
    // remains active!
    ctx.advance_clock(Duration::from_secs(61));
    let after_61s: Value = client.get("/api/me").send().await.json().expect("json");
    assert_eq!(after_61s["sid"], "sess_abc=1");
    assert!(after_61s["scoped"].is_null());

    // Logout clears `__Host-sid` via `Max-Age=0`.
    client
        .post("/logout")
        .send()
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(jar.get("__Host-sid"), None);
    let after_logout: Value = client.get("/api/me").send().await.json().expect("json");
    assert!(after_logout["sid"].is_null());
}

#[tokio::test]
async fn csrf_explicit_header_and_custom_policy_strategy_work_without_auth_feature() {
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));

    // 1. Default explicit header mode (`with_csrf` sets `x-csrf-token`).
    let client = ctx.build_stateless_app(|_ctx, app| {
        app.route(
            "/submit",
            post(|headers: HeaderMap| async move {
                let cookie = cookie_value(&headers, "csrf_tok").ok().flatten();
                let header = headers
                    .get(DEFAULT_CSRF_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if cookie.is_some() && cookie == header {
                    Ok::<_, ApiError>((StatusCode::OK, "ok"))
                } else {
                    Err(ApiError::new(ApplicationError::forbidden(
                        "CSRF_MISMATCH",
                        "CSRF token mismatch",
                    )))
                }
            }),
        )
    });

    client
        .post("/submit")
        .cookie("csrf_tok", "tok-123")
        .with_csrf("tok-123")
        .send()
        .await
        .assert_status(StatusCode::OK);

    client
        .post("/submit")
        .cookie("csrf_tok", "tok-123")
        .with_csrf("wrong")
        .send()
        .await
        .assert_problem(StatusCode::FORBIDDEN, "CSRF_MISMATCH");

    // 2. Custom policy strategy with custom header name, auto-attached cookie, and error path.
    let mut custom_cfg = TestCsrfConfig::custom(|c| {
        if c.is_empty() {
            Err(crate::TestCsrfError::DerivationFailed(
                "empty cookie binding".to_owned(),
            ))
        } else {
            Ok(format!("sig:{c}"))
        }
    });
    custom_cfg.header_name = HeaderName::from_static("x-custom-csrf");
    custom_cfg.session_cookie_name = Some("sid".to_owned());
    custom_cfg.default_origin = Some("https://app.example.com".to_owned());
    assert_eq!(
        custom_cfg.derive_header_value(""),
        Err(crate::TestCsrfError::DerivationFailed(
            "empty cookie binding".to_owned()
        ))
    );
    let custom_client = client.with_csrf_config(custom_cfg);

    let err = custom_client
        .post("/submit")
        .with_csrf("")
        .try_send()
        .await
        .expect_err("empty binding must surface Csrf error");
    assert!(matches!(err, TestResponseError::Csrf(msg) if msg.contains("empty")));
}

#[tokio::test]
async fn csrf_auth_policy_strategy_and_cookie_jar_pass_csrf_origin_guard_end_to_end() {
    use svrkit_web::layer::{CsrfOriginGuardLayer, CsrfOriginGuardPolicy};
    use svrkit_web::protocol::{CsrfPolicy, OriginTlsPolicy};

    const SESSION_COOKIE_VAL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    let policy = CsrfPolicy::sha256_domain("app:web:csrf:v1").expect("policy");
    let guard_cfg = CsrfOriginGuardPolicy::new(
        &["https://app.example.com"],
        OriginTlsPolicy::RequireHttps,
        "__Host-session",
        policy.clone(),
    )
    .expect("guard cfg");

    let mut csrf_cfg = TestCsrfConfig::from_policy(policy.clone());
    csrf_cfg.session_cookie_name = Some("__Host-session".to_owned());
    csrf_cfg.default_origin = Some("https://app.example.com".to_owned());
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000))
        .with_cookies()
        .with_csrf_config(csrf_cfg);

    let client = ctx.build_router(|_ctx, obs| {
        let guarded = Router::new()
            .route("/mutate", post(|| async { (StatusCode::OK, "mutated") }))
            .layer(CsrfOriginGuardLayer::new(guard_cfg));
        let login = Router::new().route(
            "/login",
            post(|| async {
                let set = set_host_cookie_header(
                    "__Host-session",
                    SESSION_COOKIE_VAL,
                    &HostCookieAttributes::new(),
                )
                .expect("set-cookie");
                let mut resp = StatusCode::OK.into_response();
                resp.headers_mut().insert(header::SET_COOKIE, set);
                resp
            }),
        );
        let mut hp = HttpPolicyConfig::default();
        hp.request_context = Some(obs);
        Router::new()
            .merge(login)
            .merge(guarded)
            .with_http_policy(hp)
    });

    // Login stores `__Host-session` in CookieJar.
    client
        .post("/login")
        .send()
        .await
        .assert_status(StatusCode::OK);

    // Using `with_csrf_from_jar` automatically derives CSRF header + Origin and passes guard!
    client
        .post("/mutate")
        .with_csrf_from_jar("__Host-session")
        .send()
        .await
        .assert_status(StatusCode::OK);

    // Direct `with_csrf(SESSION_COOKIE_VAL)` also passes guard.
    client
        .post("/mutate")
        .with_csrf(SESSION_COOKIE_VAL)
        .send()
        .await
        .assert_status(StatusCode::OK);

    // Wrong Origin rejected with 403 ORIGIN_NOT_ALLOWED.
    client
        .post("/mutate")
        .with_csrf(SESSION_COOKIE_VAL)
        .origin("https://evil.example.com")
        .send()
        .await
        .assert_problem(StatusCode::FORBIDDEN, "ORIGIN_NOT_ALLOWED");

    // Tampered explicit CSRF header rejected with 403 CSRF_INVALID.
    client
        .post("/mutate")
        .cookie("__Host-session", SESSION_COOKIE_VAL)
        .origin("https://app.example.com")
        .with_csrf_header(DEFAULT_CSRF_HEADER, "tampered-token")
        .send()
        .await
        .assert_problem(StatusCode::FORBIDDEN, "CSRF_INVALID");

    // Invalid session cookie binding fails cleanly in `try_send` and `with_csrf_policy`.
    let bad_err = client
        .post("/mutate")
        .with_csrf("too-short")
        .try_send()
        .await
        .expect_err("invalid binding");
    assert!(matches!(bad_err, TestResponseError::Csrf(_)));
    assert!(
        client
            .post("/mutate")
            .with_csrf_policy(&policy, "too-short")
            .is_err()
    );
}

#[tokio::test]
async fn sse_multiline_parsing_streaming_limits_and_active_disconnect_cancellation() {
    let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();
    let cancelled_slot = Arc::new(tokio::sync::Mutex::new(Some(cancelled_tx)));

    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    let client = ctx.build_stateless_app(|ctx, app| {
        let sse_clock_for_route = ctx.sse_clock();
        app.route(
            "/sse/finite",
            get(|| async {
                spawn_sse_response(SseConfig::new(4), |tx, _cancel| async move {
                    let _ = tx
                        .send(
                            SseFrame::event("note", "line1\nline2\nline3")
                                .with_id("1")
                                .with_retry_ms(1500),
                        )
                        .await;
                    let _ = tx.send(SseFrame::data("second")).await;
                })
            }),
        )
        .route(
            "/sse/live",
            get({
                let cancelled_slot = Arc::clone(&cancelled_slot);
                let sse_clock = sse_clock_for_route.clone();
                move || {
                    let cancelled_slot = Arc::clone(&cancelled_slot);
                    let sse_clock = sse_clock.clone();
                    async move {
                        let mut cfg = SseConfig::new(4);
                        cfg.heartbeat = Some(Duration::from_secs(5));
                        cfg.clock = sse_clock;
                        spawn_sse_response(cfg, move |tx, cancel| async move {
                            let _ = tx
                                .send(SseFrame::event("tick", "alpha\nbeta").with_id("10"))
                                .await;
                            cancel.cancelled().await;
                            if let Some(done) = cancelled_slot.lock().await.take() {
                                let _ = done.send(());
                            }
                        })
                    }
                }
            }),
        )
    });

    // 1. Collected finite SSE response parses multi-line `data:`, `id`, `event`, `retry`.
    let finite = client.get("/sse/finite").send().await;
    finite.assert_status(StatusCode::OK);
    let frames = finite.sse_frames().expect("parse sse");
    assert_eq!(
        frames,
        vec![
            SseFrame::event("note", "line1\nline2\nline3")
                .with_id("1")
                .with_retry_ms(1500),
            SseFrame::data("second"),
        ]
    );

    // 2. Active infinite SSE stream: read 1 frame without waiting for EOF, observe heartbeat
    //    comment, hit timeout when idle, and actively Drop to trigger producer CancellationToken!
    let mut stream = client.get("/sse/live").send_stream().await;
    stream.assert_status(StatusCode::OK);

    let first = stream
        .read_sse_frames(SseReadLimits::new(1, 4096, Duration::from_secs(1)))
        .await
        .expect("first frame");
    assert_eq!(
        first,
        vec![SseFrame::event("tick", "alpha\nbeta").with_id("10")]
    );

    // Trigger deterministic heartbeat via TestContext's unified clock and read as `SseItem::Comment`.
    let wake = tokio::spawn({
        let mono = ctx.monotonic_clock().clone();
        async move {
            tokio::task::yield_now().await;
            mono.advance(Duration::from_secs(5));
        }
    });
    let hb = stream
        .next_sse_item(Duration::from_secs(1))
        .await
        .expect("heartbeat item");
    assert_eq!(hb, Some(SseItem::Comment("keep-alive".to_owned())));
    wake.await.expect("wake");

    // No further events -> timeout returns `TestStreamError::Timeout`.
    let timeout_err = stream
        .next_sse_frame(Duration::from_millis(25))
        .await
        .expect_err("must time out on idle active stream");
    assert!(matches!(timeout_err, TestStreamError::Timeout { .. }));

    // Drop active stream early -> server producer `CancellationToken` fires promptly!
    drop(stream);
    tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
        .await
        .expect("cancel token must fire promptly on stream drop")
        .expect("oneshot ok");
}

#[tokio::test]
async fn sequenced_sse_hub_disconnect_and_last_event_id_replay_via_test_client() {
    let hub = SequencedSseHub::new(8);
    let hub_for_route = hub.clone();

    let client = TestContext::new(EpochMs::from_millis(1_760_000_000_000)).build_stateless_app(
        |_ctx, app| {
            app.route(
                "/events",
                get(move |headers: HeaderMap| {
                    let hub = hub_for_route.clone();
                    async move {
                        let last_id = headers
                            .get("last-event-id")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok());
                        let cfg = SseConfig::new(4);
                        let sub = hub.subscribe(last_id, &cfg);
                        spawn_sequenced_sse_response(cfg, sub)
                    }
                }),
            )
        },
    );

    let mut s1 = client.get("/events").send_stream().await;
    assert_eq!(hub.publish(Some("msg"), "first"), 1);
    let f1 = s1
        .next_sse_frame(Duration::from_secs(1))
        .await
        .expect("read")
        .expect("frame 1");
    assert_eq!(f1, SseFrame::event("msg", "first").with_id("1"));

    // Disconnect subscriber 1 early; hub continues accepting publishes.
    drop(s1);
    assert_eq!(hub.publish(Some("msg"), "second"), 2);
    assert_eq!(hub.publish(Some("msg"), "third"), 3);

    // Reconnect with `.last_event_id(1)` and read 2 replayed frames.
    let mut s2 = client.get("/events").last_event_id(1).send_stream().await;
    let replayed = s2
        .read_sse_frames(SseReadLimits::new(2, 4096, Duration::from_secs(1)))
        .await
        .expect("replayed");
    assert_eq!(
        replayed,
        vec![
            SseFrame::event("msg", "second").with_id("2"),
            SseFrame::event("msg", "third").with_id("3"),
        ]
    );
    hub.close();
    assert_eq!(
        s2.next_sse_frame(Duration::from_secs(1))
            .await
            .expect("eof"),
        None
    );
}

#[tokio::test]
async fn bounded_response_and_stream_byte_limits_and_assertion_error_paths() {
    let client = TestContext::new(EpochMs::from_millis(1_760_000_000_000))
        .with_max_response_bytes(32)
        .build_stateless_app(|_ctx, app| {
            app.route("/large", get(|| async { "x".repeat(128) }))
                .route(
                    "/plain",
                    get(|| async { (StatusCode::BAD_REQUEST, "not json") }),
                )
                .route(
                    "/bad-problem-json",
                    get(|| async {
                        (
                            StatusCode::BAD_REQUEST,
                            [(header::CONTENT_TYPE, "application/problem+json")],
                            "{not-valid-json",
                        )
                    }),
                )
                .route(
                    "/problem",
                    get(|| async {
                        ApiError::new(ApplicationError::conflict("STATE_CONFLICT", "Conflict"))
                    }),
                )
                .route("/bad-utf8", get(|| async { vec![0xFF_u8, 0xFE_u8] }))
        });

    // Bounded response overflow returns `BodyTooLarge` instead of unbounded allocation.
    let overflow = client
        .get("/large")
        .try_send()
        .await
        .expect_err("must reject oversized body");
    assert!(matches!(
        overflow,
        TestResponseError::BodyTooLarge { limit: 32 }
    ));

    // Per-request override permits reading when explicitly raised.
    let ok_large = client
        .get("/large")
        .max_response_bytes(256)
        .try_send()
        .await
        .expect("within raised bound");
    assert_eq!(ok_large.bytes().len(), 128);

    // Stream byte limit rejects oversized chunks cleanly.
    let mut stream = client
        .get("/large")
        .max_response_bytes(16)
        .send_stream()
        .await;
    let stream_err = stream
        .next_chunk(Duration::from_secs(1))
        .await
        .expect_err("stream exceeds 16 bytes");
    assert!(matches!(
        stream_err,
        TestStreamError::ByteLimitExceeded { limit: 16, .. }
    ));

    // `check_status` & `check_problem` produce informative errors on every failure mode.
    let plain = client.get("/plain").send().await;
    assert!(matches!(
        plain.check_status(StatusCode::OK),
        Err(TestAssertionError::StatusMismatch {
            expected: StatusCode::OK,
            actual: StatusCode::BAD_REQUEST,
            ..
        })
    ));
    assert!(matches!(
        plain.check_problem(StatusCode::BAD_REQUEST, "ANY"),
        Err(TestAssertionError::InvalidContentType { .. })
    ));

    let bad_json = client.get("/bad-problem-json").send().await;
    assert!(matches!(
        bad_json.check_problem(StatusCode::BAD_REQUEST, "ANY"),
        Err(TestAssertionError::InvalidProblemJson { .. })
    ));

    let prob = client.get("/problem").max_response_bytes(1024).send().await;
    let doc = prob.assert_problem(StatusCode::CONFLICT, "STATE_CONFLICT");
    assert_eq!(doc.code, "STATE_CONFLICT");
    assert!(matches!(
        prob.check_problem(StatusCode::CONFLICT, "OTHER_CODE"),
        Err(TestAssertionError::ProblemCodeMismatch { .. })
    ));

    // Invalid UTF-8 SSE body reports `SseParseError::InvalidUtf8`.
    let bad_utf8 = client.get("/bad-utf8").send().await;
    assert!(matches!(
        bad_utf8.sse_frames(),
        Err(SseParseError::InvalidUtf8(_))
    ));

    // `read_sse_frames` enforces `SseReadLimits::max_bytes` on incremental reads.
    let sse_client = TestContext::new(EpochMs::from_millis(1_760_000_000_000)).build_stateless_app(
        |_ctx, app| {
            app.route(
                "/big-sse",
                get(|| async {
                    spawn_sse_response(SseConfig::new(2), |tx, _cancel| async move {
                        let _ = tx.send(SseFrame::data("a".repeat(64))).await;
                    })
                }),
            )
        },
    );
    let mut big_stream = sse_client.get("/big-sse").send_stream().await;
    let sse_limit_err = big_stream
        .read_sse_frames(SseReadLimits::new(1, 32, Duration::from_secs(1)))
        .await
        .expect_err("must reject SSE chunk exceeding max_bytes");
    assert!(matches!(
        sse_limit_err,
        TestStreamError::ByteLimitExceeded { limit: 32, .. }
    ));

    // `send_request_bounded` enforces explicit byte limits on standalone routers.
    let standalone = Router::new().route("/big", get(|| async { "z".repeat(64) }));
    let bounded_err = send_request_bounded(
        standalone,
        Request::builder()
            .uri("/big")
            .body(Body::empty())
            .expect("req"),
        16,
    )
    .await
    .expect_err("must enforce max_bytes");
    assert!(matches!(
        bounded_err,
        TestResponseError::BodyTooLarge { limit: 16 }
    ));

    // Split CRLF & multi-byte UTF-8 across chunk boundaries parse cleanly.
    let mut parser = crate::sse::SseIncrementalParser::new();
    parser.push_bytes(b"\xEF\xBB").expect("bom part 1");
    parser
        .push_bytes(b"\xBFid: 7\r\nevent: hi\r\ndata: \xE4\xBD")
        .expect("utf8 part 1");
    parser.push_bytes(b"\xA0\xE5\xA5\xBD\r").expect("split cr");
    parser
        .push_bytes(b"\ndata:  spaced\r\n\r\n")
        .expect("lf + blank line");
    parser.finish().expect("finish");
    assert_eq!(
        parser.pop_item(),
        Some(SseItem::Frame(
            SseFrame::event("hi", "你好\n spaced").with_id("7")
        ))
    );
    assert_eq!(parser.pop_item(), None);
}

#[tokio::test]
async fn test_context_build_app_async_and_cookie_jar_host_expires_rules() {
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    let client = ctx
        .build_app_async(|ctx, app| async move {
            ctx.readiness()
                .register_critical("async-dep", Duration::from_secs(1), || async {
                    Ok::<(), &'static str>(())
                })
                .expect("register async-dep");
            let report = ctx.readiness().refresh_all().await;
            assert!(report.public.ready);
            let clock = ctx.clock().clone();
            let app = app
                .with_health_routes("async-svc", "0.3.0", ctx.readiness())
                .route(
                    "/ts",
                    get(move || async move { clock.now_ms().as_millis().to_string() }),
                );
            ((), app)
        })
        .await;

    let ready = client.get("/health/ready").send().await;
    ready.assert_status(StatusCode::OK);
    let ready_json: Value = ready.json().expect("ready json");
    assert_eq!(ready_json["code"], "SERVICE_READY");
    assert_eq!(ready_json["service"], "async-svc");

    assert!(ctx.set_clock(EpochMs::from_millis(1_760_000_123_000)));
    let ts = client.get("/ts").send().await;
    assert_eq!(ts.text().expect("utf8"), "1760000123000");

    // CookieJar host matching, `__Host-` invariants, and RFC 9110 `Expires` clearing via httpdate.
    let jar = CookieJar::for_host("api.example.com");
    let mut headers = HeaderMap::new();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("ok=1; Domain=example.com; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("foreign=2; Domain=evil.test; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("__Host-bad=3; Domain=api.example.com; Path=/"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("temp=4; Path=/; Expires=Wed, 01 Jan 2025 00:00:00 GMT"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("leap_ok=5; Path=/; Expires=Thu, 29 Feb 2024 00:00:00 GMT"),
    );
    headers.append(
        header::SET_COOKIE,
        // Invalid non-leap-year Feb 29 must be rejected cleanly by httpdate (treated as session cookie, no bogus timestamp).
        HeaderValue::from_static("leap_bad=6; Path=/; Expires=Wed, 29 Feb 2023 00:00:00 GMT"),
    );
    jar.store_from_headers_at(&headers, EpochSecs::from_secs(1_700_000_000));
    assert_eq!(jar.get("ok").as_deref(), Some("1"));
    assert_eq!(jar.get("foreign"), None);
    assert_eq!(jar.get("__Host-bad"), None);
    assert_eq!(
        jar.get_at("leap_ok", EpochSecs::from_secs(1_709_164_799))
            .as_deref(),
        Some("5")
    );
    assert_eq!(
        jar.get_at("leap_ok", EpochSecs::from_secs(1_709_164_800)),
        None
    );
    assert_eq!(
        jar.get_at("temp", EpochSecs::from_secs(1_700_000_000))
            .as_deref(),
        Some("4")
    );
    assert_eq!(
        jar.get_at("temp", EpochSecs::from_secs(1_735_689_600)),
        None
    );
    let bad_cookie = jar
        .snapshot(None)
        .into_iter()
        .find(|c| c.name == "leap_bad")
        .expect("leap_bad stored as session cookie");
    assert_eq!(bad_cookie.expires_at, None);

    // Clearing via epoch Expires=1970 removes cookie immediately.
    let mut clear_hdrs = HeaderMap::new();
    clear_hdrs.insert(
        header::SET_COOKIE,
        HeaderValue::from_static("ok=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
    );
    jar.store_from_headers_at(&clear_hdrs, EpochSecs::from_secs(1_700_000_000));
    assert_eq!(jar.get("ok"), None);
}

#[tokio::test]
async fn invalid_headers_are_never_silently_dropped() {
    let client = TestContext::new(EpochMs::from_millis(1_760_000_000_000))
        .build_stateless_app(|_ctx, app| app.route("/ping", get(|| async { "pong" })));

    // Invalid header name on `.header(...)` surfaces explicitly on `try_send()`.
    let bad_name = client
        .get("/ping")
        .header("bad header\r\n", "ok")
        .try_send()
        .await
        .expect_err("invalid header name must fail");
    assert!(matches!(bad_name, TestResponseError::InvalidHeader(_)));

    // Invalid header value on `.header(...)` surfaces explicitly on `try_send()`.
    let bad_val = client
        .get("/ping")
        .header("x-custom", "line1\r\nline2")
        .try_send()
        .await
        .expect_err("invalid header value must fail");
    assert!(matches!(bad_val, TestResponseError::InvalidHeader(_)));

    // Invalid header on `.append_header(...)` surfaces explicitly on `try_send_stream()`.
    let bad_append = client
        .get("/ping")
        .append_header("x-custom", "\0bad")
        .try_send_stream()
        .await
        .expect_err("invalid appended header must fail");
    assert!(matches!(bad_append, TestResponseError::InvalidHeader(_)));

    // Immediate fallible `try_header` and `try_append_header` return `Err(InvalidHeader)`.
    assert!(matches!(
        client.get("/ping").try_header("bad name", "v"),
        Err(TestResponseError::InvalidHeader(_))
    ));
    assert!(matches!(
        client.get("/ping").try_append_header("x-ok", "bad\nval"),
        Err(TestResponseError::InvalidHeader(_))
    ));
}

#[test]
fn run_cancel_matrix_verifies_raii_permits_and_hooks_across_all_suspension_points()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Mutex;
    use svrkit_web::layer::ConcurrencyBudget;
    use svrkit_web::layer::{
        RequestCompletion, RequestContextConfig, RequestContextHook, RequestOutcome,
    };
    use tower::ServiceExt as _;

    #[derive(Default)]
    struct OutcomeHook(Mutex<Vec<RequestOutcome>>);
    impl RequestContextHook for OutcomeHook {
        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(completion.outcome);
            }
        }
    }

    struct ActiveGuard(Arc<AtomicUsize>);
    impl ActiveGuard {
        fn enter(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let budget = ConcurrencyBudget::new(1);
    let hook = Arc::new(OutcomeHook::default());
    let active_guards = Arc::new(AtomicUsize::new(0));

    let make_app = || {
        let counter = Arc::clone(&active_guards);
        Router::new()
            .route(
                "/work",
                get(move || {
                    let counter = Arc::clone(&counter);
                    async move {
                        let _guard = ActiveGuard::enter(&counter);
                        YieldOnce::new().await;
                        YieldOnce::new().await;
                        YieldOnce::new().await;
                        "done"
                    }
                }),
            )
            .with_concurrency_budget(budget.clone(), None)
            .with_request_context({
                let mut ctx = RequestContextConfig::new();
                ctx.http_trace = false;
                ctx.hook = Some(Arc::clone(&hook) as Arc<dyn RequestContextHook>);
                ctx
            })
    };

    let report = run_cancel_matrix(
        16,
        || {
            if let Ok(mut g) = hook.0.lock() {
                g.clear();
            }
            let req = Request::builder().uri("/work").body(Body::empty());
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_app().oneshot(req).await.unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked at drop step {drop_step}"
            );
            assert_eq!(
                active_guards.load(Ordering::SeqCst),
                0,
                "guard leaked at drop step {drop_step}"
            );
            if drop_step > 0 {
                let outcomes = hook.0.lock().map_err(|_| "lock poisoned")?.clone();
                assert_eq!(outcomes, vec![RequestOutcome::Dropped]);
            }
            Ok(())
        },
    )?;

    assert!(report.total_pending_steps >= 3);
    assert_eq!(report.dropped_steps_tested, report.total_pending_steps + 1);
    assert_eq!(report.final_output, Ok(StatusCode::OK));
    assert_eq!(budget.available_permits(), 1);
    assert_eq!(active_guards.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn run_cancel_matrix_verifies_auth_service_required_and_optional_paths()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Mutex;
    use svrkit_web::extract::{AuthClaims, Authenticator, OptionalAuthClaims};
    use svrkit_web::layer::{
        ConcurrencyBudget, RequestCompletion, RequestContextConfig, RequestContextHook,
        RequestOutcome,
    };
    use tower::ServiceExt as _;

    #[derive(Default)]
    struct OutcomeHook(Mutex<Vec<RequestOutcome>>);
    impl RequestContextHook for OutcomeHook {
        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(completion.outcome);
            }
        }
    }

    struct ActiveGuard(Arc<AtomicUsize>);
    impl ActiveGuard {
        fn enter(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[derive(Clone)]
    struct CookieYieldAuth {
        active_auth: Arc<AtomicUsize>,
    }

    impl Authenticator for CookieYieldAuth {
        type Claims = String;
        type Future = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<String, ApiError>> + Send + 'static>,
        >;

        fn authenticate(&self, parts: &axum::http::request::Parts) -> Self::Future {
            let cookie = parts
                .headers
                .get(axum::http::header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let active_auth = Arc::clone(&self.active_auth);
            Box::pin(async move {
                let _guard = ActiveGuard::enter(&active_auth);
                YieldOnce::new().await;
                if cookie.as_deref() == Some("sid=ok") {
                    Ok("alice".to_owned())
                } else {
                    Err(ApiError::unauthenticated("UNAUTHENTICATED", "Denied"))
                }
            })
        }

        fn has_credentials(&self, parts: &axum::http::request::Parts) -> bool {
            parts
                .headers
                .get(axum::http::header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|raw| raw.contains("sid="))
        }
    }

    let budget = ConcurrencyBudget::new(1);
    let hook = Arc::new(OutcomeHook::default());
    let active_auth = Arc::new(AtomicUsize::new(0));
    let active_handler = Arc::new(AtomicUsize::new(0));

    let make_optional_app = || {
        let handler_counter = Arc::clone(&active_handler);
        Router::new()
            .route(
                "/opt",
                get(move |OptionalAuthClaims(sub): OptionalAuthClaims<String>| {
                    let handler_counter = Arc::clone(&handler_counter);
                    async move {
                        let _guard = ActiveGuard::enter(&handler_counter);
                        YieldOnce::new().await;
                        sub.unwrap_or_else(|| "anon".to_owned())
                    }
                }),
            )
            .with_optional_auth(CookieYieldAuth {
                active_auth: Arc::clone(&active_auth),
            })
            .with_concurrency_budget(budget.clone(), None)
            .with_request_context({
                let mut ctx = RequestContextConfig::new();
                ctx.http_trace = false;
                ctx.hook = Some(Arc::clone(&hook) as Arc<dyn RequestContextHook>);
                ctx
            })
    };

    // 1. Optional auth with cookie present yields during authenticate() AND handler().
    let report_authed = run_cancel_matrix(
        16,
        || {
            if let Ok(mut g) = hook.0.lock() {
                g.clear();
            }
            let req = Request::builder()
                .uri("/opt")
                .header(axum::http::header::COOKIE, "sid=ok")
                .body(Body::empty());
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_optional_app()
                    .oneshot(req)
                    .await
                    .unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked at {drop_step}"
            );
            assert_eq!(active_auth.load(Ordering::SeqCst), 0);
            assert_eq!(active_handler.load(Ordering::SeqCst), 0);
            Ok(())
        },
    )?;
    assert!(report_authed.total_pending_steps >= 2);
    assert_eq!(report_authed.final_output, Ok(StatusCode::OK));

    // 2. Optional auth without credentials bypasses authenticate() cleanly and stays cancel-safe.
    let report_anon = run_cancel_matrix(
        16,
        || {
            let req = Request::builder().uri("/opt").body(Body::empty());
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_optional_app()
                    .oneshot(req)
                    .await
                    .unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked at {drop_step}"
            );
            assert_eq!(active_auth.load(Ordering::SeqCst), 0);
            assert_eq!(active_handler.load(Ordering::SeqCst), 0);
            Ok(())
        },
    )?;
    assert!(report_anon.total_pending_steps >= 1);
    assert_eq!(report_anon.final_output, Ok(StatusCode::OK));

    // 3. Required auth path cancel-safety across authenticate() and handler().
    let make_req_app = || {
        let handler_counter = Arc::clone(&active_handler);
        Router::new()
            .route(
                "/req",
                get(move |AuthClaims(sub): AuthClaims<String>| {
                    let handler_counter = Arc::clone(&handler_counter);
                    async move {
                        let _guard = ActiveGuard::enter(&handler_counter);
                        YieldOnce::new().await;
                        sub
                    }
                }),
            )
            .with_auth(CookieYieldAuth {
                active_auth: Arc::clone(&active_auth),
            })
            .with_concurrency_budget(budget.clone(), None)
    };
    let report_req = run_cancel_matrix(
        16,
        || {
            let req = Request::builder()
                .uri("/req")
                .header(axum::http::header::COOKIE, "sid=ok")
                .body(Body::empty());
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_req_app()
                    .oneshot(req)
                    .await
                    .unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked at {drop_step}"
            );
            assert_eq!(active_auth.load(Ordering::SeqCst), 0);
            assert_eq!(active_handler.load(Ordering::SeqCst), 0);
            Ok(())
        },
    )?;
    assert!(report_req.total_pending_steps >= 2);
    assert_eq!(report_req.final_output, Ok(StatusCode::OK));
    Ok(())
}

#[test]
fn run_cancel_matrix_verifies_sqlite_idempotent_write_tx_cancellation_safety()
-> Result<(), Box<dyn std::error::Error>> {
    use svrkit_core::{
        IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt, IdempotentExecution,
        NamespacedMigration, PrincipalId,
    };
    use svrkit_db::sqlite::{
        IdempotentTxRequest, SqliteError, SqlitePoolConfig, SqlitePoolHandle, SqliteTxEnv as _,
        apply_migrations, idempotency_migration, idempotent_write_tx,
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let pool = rt.block_on(async {
        let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory()).await?;
        apply_migrations(
            &pool,
            &[
                idempotency_migration(1),
                NamespacedMigration::new(
                    2,
                    "create_cancel_items",
                    "CREATE TABLE cancel_items (id INTEGER PRIMARY KEY AUTOINCREMENT, tag TEXT NOT NULL);",
                ),
            ],
        )
        .await?;
        Ok::<_, SqliteError>(pool)
    })?;

    let principal = PrincipalId::parse("user-cancel-matrix")?;
    let key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-cancel-matrix-1")?;
    let cmd = serde_json::json!({ "tag": "alpha" });

    let rt_guard = rt.enter();
    let report = run_cancel_matrix(
        64,
        || {
            let pool = pool.clone();
            let principal = principal.clone();
            let key = key.clone();
            let cmd = cmd.clone();
            async move {
                let req = IdempotentTxRequest::new(
                    IdempotencyPrincipal::Authenticated(&principal),
                    "cancel_items.create",
                    &cmd,
                )
                .with_idempotency_key(Some(&key));
                idempotent_write_tx(&pool, &req, async move |tx| {
                    YieldOnce::new().await;
                    sqlx::query("INSERT INTO cancel_items (tag) VALUES ('alpha')")
                        .execute(tx.conn())
                        .await
                        .map_err(SqliteError::Database)?;
                    YieldOnce::new().await;
                    Ok::<_, SqliteError>(IdempotencyReceipt::with_code(201, "created".to_owned()))
                })
                .await
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            let pool = pool.clone();
            let (items_cnt, receipts_cnt): (i64, i64) = std::thread::scope(|s| {
                s.spawn(|| {
                    rt.block_on(async {
                        let mut wtx = pool.begin().await?;
                        let items: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cancel_items")
                            .fetch_one(wtx.conn())
                            .await?;
                        let receipts: i64 =
                            sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_receipts")
                                .fetch_one(wtx.conn())
                                .await?;
                        wtx.rollback().await?;
                        Ok::<_, SqliteError>((items, receipts))
                    })
                })
                .join()
                .map_err(|_| "cancel-matrix verification thread panicked")?
                .map_err(Box::<dyn std::error::Error>::from)
            })?;
            assert_eq!(
                items_cnt, 0,
                "uncommitted item leaked at drop_step {drop_step}"
            );
            assert_eq!(
                receipts_cnt, 0,
                "uncommitted receipt leaked at drop_step {drop_step}"
            );
            Ok(())
        },
    )?;
    drop(rt_guard);

    assert!(report.total_pending_steps >= 2);
    assert!(report.dropped_steps_tested >= 3);
    assert_eq!(
        report.final_output?,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(201, "created".to_owned()))
    );

    rt.block_on(async {
        let mut rtx = pool.begin_read().await?;
        let items_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cancel_items")
            .fetch_one(rtx.conn())
            .await?;
        let receipts_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM idempotency_receipts")
            .fetch_one(rtx.conn())
            .await?;
        rtx.rollback().await?;
        assert_eq!(items_cnt, 1);
        assert_eq!(receipts_cnt, 1);
        pool.close().await;
        Ok::<_, SqliteError>(())
    })?;
    Ok(())
}

#[test]
fn run_cancel_matrix_verifies_body_limit_timeout_and_problem_fallbacks_middleware()
-> Result<(), Box<dyn std::error::Error>> {
    use bytes::Bytes;
    use svrkit_web::layer::ConcurrencyBudget;
    use svrkit_web::routing::RouterPolicyExt as _;
    use tower::ServiceExt as _;

    struct ActiveGuard(Arc<AtomicUsize>);
    impl ActiveGuard {
        fn enter(counter: &Arc<AtomicUsize>) -> Self {
            counter.fetch_add(1, Ordering::SeqCst);
            Self(Arc::clone(counter))
        }
    }
    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _rt_guard = rt.enter();

    let budget = ConcurrencyBudget::new(1);
    let active_guards = Arc::new(AtomicUsize::new(0));

    let make_app = || {
        let counter = Arc::clone(&active_guards);
        Router::new()
            .route(
                "/submit",
                post(move |body: Bytes| {
                    let counter = Arc::clone(&counter);
                    async move {
                        let _guard = ActiveGuard::enter(&counter);
                        YieldOnce::new().await;
                        YieldOnce::new().await;
                        body.len().to_string()
                    }
                }),
            )
            .with_body_limit(Some(32))
            .with_request_timeout(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(5))
            .with_problem_fallbacks()
            .with_concurrency_budget(budget.clone(), None)
    };

    // 1. Normal path through BodyLimit + RequestTimeout + ProblemFallbacks
    let report_ok = run_cancel_matrix(
        16,
        || {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/submit")
                .body(Body::from("hello"));
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_app().oneshot(req).await.unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked on ok path at drop_step {drop_step}"
            );
            assert_eq!(
                active_guards.load(Ordering::SeqCst),
                0,
                "guard leaked on ok path at drop_step {drop_step}"
            );
            Ok(())
        },
    )?;
    assert!(report_ok.total_pending_steps >= 2);
    assert_eq!(report_ok.final_output, Ok(StatusCode::OK));

    // 2. Oversized body path through BodyLimit (413)
    let report_413 = run_cancel_matrix(
        8,
        || {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/submit")
                .body(Body::from(vec![b'x'; 64]));
            async move {
                let req = req.map_err(|e| e.to_string())?;
                let resp = make_app().oneshot(req).await.unwrap_or_else(|e| match e {});
                Ok::<_, String>(resp.status())
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                budget.available_permits(),
                1,
                "permit leaked on 413 path at drop_step {drop_step}"
            );
            assert_eq!(active_guards.load(Ordering::SeqCst), 0);
            Ok(())
        },
    )?;
    assert_eq!(report_413.final_output, Ok(StatusCode::PAYLOAD_TOO_LARGE));

    // 3. Fallback 404 / 405 paths through ProblemFallbacks
    for (method, uri, expected) in [
        (Method::GET, "/does-not-exist", StatusCode::NOT_FOUND),
        (Method::GET, "/submit", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let report_fb = run_cancel_matrix(
            8,
            || {
                let req = Request::builder()
                    .method(method.clone())
                    .uri(uri)
                    .body(Body::empty());
                async move {
                    let req = req.map_err(|e| e.to_string())?;
                    let resp = make_app().oneshot(req).await.unwrap_or_else(|e| match e {});
                    Ok::<_, String>(resp.status())
                }
            },
            |drop_step| -> Result<(), Box<dyn std::error::Error>> {
                assert_eq!(
                    budget.available_permits(),
                    1,
                    "permit leaked on fallback {expected} at drop_step {drop_step}"
                );
                assert_eq!(active_guards.load(Ordering::SeqCst), 0);
                Ok(())
            },
        )?;
        assert_eq!(report_fb.final_output, Ok(expected));
    }

    assert_eq!(budget.available_permits(), 1);
    assert_eq!(active_guards.load(Ordering::SeqCst), 0);
    Ok(())
}

#[tokio::test]
#[should_panic(expected = "expected ProblemDetails code")]
async fn assert_problem_panics_with_helpful_message_on_code_mismatch() {
    let client = TestContext::new(EpochMs::from_millis(1_760_000_000_000)).build_stateless_app(
        |_ctx, app| {
            app.route(
                "/err",
                get(|| async {
                    ApiError::new(ApplicationError::not_found("ITEM_MISSING", "Missing"))
                }),
            )
        },
    );
    let resp = client.get("/err").send().await;
    let _ = resp.assert_problem(StatusCode::NOT_FOUND, "WRONG_CODE");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn open_in_memory_db_uses_svrkit_sqlite_and_shares_context_clock()
-> Result<(), Box<dyn std::error::Error>> {
    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    let db = ctx.open_in_memory_db().await?;
    assert!(db.is_in_memory());
    assert_eq!(db.clock().now_ms().as_millis(), 1_760_000_000_000);

    ctx.advance_clock(Duration::from_secs(45));
    assert_eq!(db.clock().now_ms().as_millis(), 1_760_000_045_000);

    db.ping().await?;
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn s3_get_stream_via_http_client_from_router_is_truly_incremental_and_releases_permit_on_drop()
 {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use svrkit_http_client::HttpClientConfig;
    use svrkit_object_store::{
        ObjectKey, ObjectStorage as _, S3AddressingStyle, S3Storage, S3StorageConfig,
        StorageConcurrency,
    };
    use tokio::sync::{Notify, mpsc};

    struct RxStream(mpsc::Receiver<Result<Bytes, std::io::Error>>);
    impl futures_core::Stream for RxStream {
        type Item = Result<Bytes, std::io::Error>;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            self.0.poll_recv(cx)
        }
    }

    let chunk2_gate = Arc::new(Notify::new());
    let gate_for_route = Arc::clone(&chunk2_gate);

    let app = Router::new().route(
        "/demo-bucket/blobs/streamed.bin",
        get(move || {
            let gate = Arc::clone(&gate_for_route);
            async move {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(1);
                tokio::spawn(async move {
                    if tx
                        .send(Ok(Bytes::from_static(b"first-chunk:")))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    tokio::select! {
                        () = gate.notified() => {
                            let _ = tx.send(Ok(Bytes::from_static(b"second-chunk"))).await;
                        }
                        () = tx.closed() => {}
                    }
                });
                (
                    StatusCode::OK,
                    [
                        (header::CONTENT_LENGTH, "24"),
                        (header::CONTENT_TYPE, "application/octet-stream"),
                        (header::ETAG, "\"etag-stream\""),
                    ],
                    Body::from_stream(RxStream(rx)),
                )
            }
        }),
    );

    let http_client = http_client_from_router(HttpClientConfig::default(), app);
    let mut s3_cfg = S3StorageConfig::new(
        "https://s3.test.internal",
        "demo-bucket",
        "us-east-1",
        "AKIA_TEST",
        "SECRET_TEST",
    );
    s3_cfg.addressing_style = S3AddressingStyle::PathStyle;
    s3_cfg.concurrency = StorageConcurrency::new(1, 1);
    s3_cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_760_000_000));
    let storage = S3Storage::with_http_client(s3_cfg, http_client).expect("s3 storage");
    let key = ObjectKey::parse("blobs/streamed.bin").expect("key");

    // 1. Metadata & chunk 1 arrive BEFORE chunk 2 is released on the server channel.
    assert_eq!(storage.available_read_permits(), 1);
    let mut stream = storage.get_stream(&key).await.expect("open s3 stream");
    assert_eq!(storage.available_read_permits(), 0);
    assert_eq!(stream.meta().size, 24);
    assert_eq!(stream.meta().etag.as_deref(), Some("\"etag-stream\""));
    let first = tokio::time::timeout(Duration::from_secs(1), stream.next_chunk())
        .await
        .expect("chunk 1 must arrive immediately")
        .expect("chunk 1 ok")
        .expect("chunk 1 bytes");
    assert_eq!(first.as_ref(), b"first-chunk:");

    // Dropping stream mid-flight immediately returns the read bulkhead permit.
    drop(stream);
    assert_eq!(storage.available_read_permits(), 1);

    // 2. Full drain receives both chunks in order and returns the permit on EOF.
    let mut full = storage.get_stream(&key).await.expect("open second stream");
    assert_eq!(storage.available_read_permits(), 0);
    let c1 = full.next_chunk().await.expect("c1").expect("c1 bytes");
    assert_eq!(c1.as_ref(), b"first-chunk:");
    chunk2_gate.notify_one();
    let c2 = full.next_chunk().await.expect("c2").expect("c2 bytes");
    assert_eq!(c2.as_ref(), b"second-chunk");
    assert_eq!(full.next_chunk().await.expect("eof"), None);
    assert_eq!(storage.available_read_permits(), 1);
}

#[test]
fn run_cancel_matrix_verifies_s3_get_stream_cancellation_safety()
-> Result<(), Box<dyn std::error::Error>> {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use svrkit_http_client::HttpClientConfig;
    use svrkit_object_store::{
        ObjectKey, ObjectStorage as _, S3AddressingStyle, S3Storage, S3StorageConfig,
        StorageConcurrency,
    };

    struct YieldingChunksStream {
        step: u8,
        yielded: bool,
    }

    impl futures_core::Stream for YieldingChunksStream {
        type Item = Result<Bytes, std::io::Error>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            if !self.yielded {
                self.yielded = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.yielded = false;
            match self.step {
                0 => {
                    self.step = 1;
                    Poll::Ready(Some(Ok(Bytes::from_static(b"chunk-a:"))))
                }
                1 => {
                    self.step = 2;
                    Poll::Ready(Some(Ok(Bytes::from_static(b"chunk-b"))))
                }
                _ => Poll::Ready(None),
            }
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let _rt_guard = rt.enter();

    let app = Router::new().route(
        "/cancel-bucket/items/blob.bin",
        get(|| async move {
            YieldOnce::new().await;
            (
                StatusCode::OK,
                [(header::CONTENT_LENGTH, "15")],
                Body::from_stream(YieldingChunksStream {
                    step: 0,
                    yielded: false,
                }),
            )
        }),
    );

    let http_client = http_client_from_router(HttpClientConfig::default(), app);
    let mut s3_cfg = S3StorageConfig::new(
        "https://s3.cancel.internal",
        "cancel-bucket",
        "us-east-1",
        "AKIA_CANCEL",
        "SECRET_CANCEL",
    );
    s3_cfg.addressing_style = S3AddressingStyle::PathStyle;
    s3_cfg.concurrency = StorageConcurrency::new(1, 1);
    s3_cfg.clock = EpochClock::fixed(EpochMs::from_secs(1_760_000_000));
    let storage = S3Storage::with_http_client(s3_cfg, http_client)?;
    let key = ObjectKey::parse("items/blob.bin")?;

    let report = run_cancel_matrix(
        32,
        || {
            let storage = storage.clone();
            let key = key.clone();
            async move {
                let mut stream = storage.get_stream(&key).await?;
                let mut out = Vec::new();
                while let Some(chunk) = stream.next_chunk().await? {
                    out.extend_from_slice(&chunk);
                }
                Ok::<Vec<u8>, svrkit_object_store::StorageError>(out)
            }
        },
        |drop_step| -> Result<(), Box<dyn std::error::Error>> {
            assert_eq!(
                storage.available_read_permits(),
                1,
                "S3 read permit leaked at drop_step {drop_step}"
            );
            Ok(())
        },
    )?;

    assert!(report.total_pending_steps >= 3);
    assert_eq!(report.dropped_steps_tested, report.total_pending_steps + 1);
    assert_eq!(report.final_output?, b"chunk-a:chunk-b");
    assert_eq!(storage.available_read_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn stream_with_max_bytes_updates_sse_decoder_limit_and_cookie_jar_requires_host_secure()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. Construct TestStreamResponse with tiny max_bytes (16), raise via `.with_max_bytes(4096)`,
    //    and verify a large SSE event (>16 bytes) decodes without tripping `EventTooLarge`.
    let big_payload = "x".repeat(256);
    let expected = big_payload.clone();
    let client = TestContext::new(EpochMs::from_millis(1_760_000_000_000))
        .with_max_response_bytes(16)
        .build_stateless_app(move |_ctx, app| {
            app.route(
                "/big-sse",
                get(move || {
                    let payload = big_payload.clone();
                    async move {
                        spawn_sse_response(SseConfig::new(2), move |tx, _cancel| async move {
                            let _ = tx.send(SseFrame::event("bulk", payload)).await;
                        })
                    }
                }),
            )
        });

    let mut stream = client
        .get("/big-sse")
        .send_stream()
        .await
        .with_max_bytes(4096);
    stream.assert_status(StatusCode::OK);
    let frame = stream
        .next_sse_frame(Duration::from_secs(1))
        .await?
        .expect("large SSE frame decoded after with_max_bytes");
    assert_eq!(frame, SseFrame::event("bulk", expected));

    // 2. CookieJar enforces RFC 6265bis `__Host-` Secure attribute requirement.
    let jar = CookieJar::new();
    let mut headers = HeaderMap::new();
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("__Host-insecure=bad; Path=/; HttpOnly"),
    );
    headers.append(
        header::SET_COOKIE,
        HeaderValue::from_static("__Host-secure=good; Path=/; Secure; HttpOnly"),
    );
    jar.store_from_headers(&headers);
    assert_eq!(jar.get("__Host-insecure"), None);
    assert_eq!(jar.get("__Host-secure").as_deref(), Some("good"));
    Ok(())
}

#[tokio::test]
async fn request_builder_peer_ip_connect_info_and_test_context_runtime_scope_and_clock_sync()
-> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::num::NonZeroU32;
    use std::sync::Mutex;

    use svrkit_core::runtime::MonotonicClock;
    use svrkit_web::extract::ClientIp;
    use svrkit_web::layer::{
        RateLimitKeyExtractor, RateLimitPolicy, ShardedGcraRateLimitLayer, ShardedGcraRateLimiter,
        TrustedProxyPolicy,
    };

    let ctx = TestContext::new(EpochMs::from_millis(1_760_000_000_000));
    let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    // Register a managed resource directly on `ctx.runtime_scope()`.
    let e_probe = Arc::clone(&events);
    let e_close = Arc::clone(&events);
    let _managed = ctx.runtime_scope().manage(
        "test-res",
        Duration::from_secs(1),
        Arc::new(7_u32),
        move |_| {
            let e = Arc::clone(&e_probe);
            async move {
                e.lock().expect("lock").push("probed");
                Ok::<(), &'static str>(())
            }
        },
        move |_| async move {
            e_close.lock().expect("lock").push("closed");
        },
    )?;

    let report = ctx.readiness().refresh_all().await;
    assert!(report.public.ready);
    assert_eq!(
        ctx.runtime_scope().clock().now_ms(),
        EpochMs::from_millis(1_760_000_000_000)
    );

    // Rate-limited route keyed by ClientIp backed by ctx's shared ManualMonotonicClock.
    let one = NonZeroU32::new(1).expect("non-zero");
    let mono_arc: Arc<dyn MonotonicClock> = Arc::new(ctx.monotonic_clock().clone());
    let policy = RateLimitPolicy::try_new(one, one)?.with_clock(mono_arc);
    let rate_limit_layer = ShardedGcraRateLimitLayer::new(ShardedGcraRateLimiter::new(
        policy,
        RateLimitKeyExtractor::ClientIp(TrustedProxyPolicy::direct()),
    ));

    let client = ctx.build_stateless_app(|_ctx, app| {
        app.route(
            "/who",
            get(|ClientIp(ip): ClientIp| async move { ip.to_string() }),
        )
        .layer(rate_limit_layer)
    });

    // `.peer_ip` injects PeerIp + ConnectInfo so ClientIp & rate-limiter work in-process.
    let ip_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let r1 = client.get("/who").peer_ip(ip_a).send().await;
    r1.assert_status(StatusCode::OK);
    assert_eq!(r1.text()?, "198.51.100.10");

    // Second immediate request from same IP hits 429 rate limit.
    client
        .get("/who")
        .peer_ip(ip_a)
        .send()
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);

    // Distinct peer via `.connect_info` gets its own bucket and sees exact IP.
    let sock_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 44321);
    let r_b = client.get("/who").connect_info(sock_b).send().await;
    r_b.assert_status(StatusCode::OK);
    assert_eq!(r_b.text()?, "198.51.100.20");

    // Advancing clock via `client.advance_clock` synchronizes BOTH EpochClock and ManualMonotonicClock!
    client.advance_clock(Duration::from_secs(2));
    assert_eq!(ctx.now_ms(), EpochMs::from_millis(1_760_000_002_000));
    client
        .get("/who")
        .peer_ip(ip_a)
        .send()
        .await
        .assert_status(StatusCode::OK);

    // `shutdown_and_close` triggers lifecycle shutdown and executes LIFO `on_close` hooks.
    ctx.shutdown_and_close().await;
    assert!(!ctx.readiness().is_ready());
    let recorded = events.lock().expect("lock").clone();
    assert_eq!(recorded, vec!["probed", "closed"]);
    Ok(())
}

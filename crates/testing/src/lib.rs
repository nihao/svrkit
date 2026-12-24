#![forbid(unsafe_code)]
//! Full-featured in-process HTTP test harness for driving Axum routers without TCP ports.
//!
//! # Quick Start with [`TestContext`]
//!
//! ```
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use std::time::Duration;
//!
//! use axum::Json;
//! use axum::extract::{Extension, State};
//! use axum::http::StatusCode;
//! use axum::routing::get;
//! use serde_json::{Value, json};
//! use svrkit_http::observation::ObservedContext;
//! use svrkit_runtime::clock::EpochClock;
//! use svrkit_testing::TestContext;
//!
//! #[derive(Clone)]
//! struct AppState {
//!     clock: EpochClock,
//! }
//!
//! let ctx = TestContext::new(1_760_000_000_000);
//! let host = ctx.build_app(|ctx, app| {
//!     let state = AppState {
//!         clock: ctx.clock().clone(),
//!     };
//!     let app = app.route(
//!         "/time",
//!         get(|State(state): State<AppState>, Extension(obs): Extension<ObservedContext>| async move {
//!             Json(json!({
//!                 "app_ms": state.clock.now_millis(),
//!                 "observed_ms": obs.started_at_ms,
//!             }))
//!         }),
//!     );
//!     (state, app)
//! });
//!
//! let r1 = host.get("/time").send().await;
//! r1.assert_status(StatusCode::OK);
//! let v1: Value = r1.json().expect("json");
//! assert_eq!(v1["app_ms"], 1_760_000_000_000_i64);
//! assert_eq!(v1["observed_ms"], 1_760_000_000_000_i64);
//!
//! ctx.advance_clock(Duration::from_secs(30));
//! let r2 = host.get("/time").send().await;
//! let v2: Value = r2.json().expect("json");
//! assert_eq!(v2["app_ms"], 1_760_000_030_000_i64);
//! assert_eq!(v2["observed_ms"], 1_760_000_030_000_i64);
//! assert_eq!(ctx.metrics_snapshot().requests_total, 2);
//! # });
//! ```

pub mod context;
pub mod cookies;
pub mod csrf;
pub mod host;
pub mod response;
pub mod sse;

pub use context::TestContext;
pub use cookies::{CookieJar, StoredCookie};
pub use csrf::TestCsrfConfig;
pub use host::{
    TestHost, TestRequestBuilder, send_request, send_request_bounded, send_streaming_request,
};
pub use response::{
    DEFAULT_MAX_RESPONSE_BYTES, TestAssertionError, TestResponse, TestResponseError,
    TestStreamError, TestStreamResponse,
};
pub use sse::{SseFrame, SseItem, SseParseError, SseReadLimits, parse_sse_frames, parse_sse_items};

#[cfg(test)]
mod tests {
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
    use svrkit_auth::{ExpiringClaims, SignedTokenCodec, SignedTokenError};
    use svrkit_core::{ApplicationError, ProblemPolicy};
    use svrkit_http::headers::{HEADER_IDEMPOTENCY_KEY, cookie_value, extract_optional_bearer_str};
    use svrkit_http::module::AppBuilder;
    use svrkit_http::observation::{ObservationConfig, ObservedContext};
    use svrkit_http::protocol::{HostCookieAttributes, format_version_etag};
    use svrkit_http::request::IfMatchVersion;
    use svrkit_http::response::{
        ApiError, ManualSseClock, ReplyWithEtag, SequencedSseHub, SseClock, SseConfig, SseFrame,
        conditional_immutable_response, spawn_sequenced_sse_response, spawn_sse_response,
    };
    use svrkit_http::security::{
        DEFAULT_CSRF_HEADER, clear_host_cookie_header, set_host_cookie_header,
    };
    use svrkit_http::stack::HttpStack;
    use svrkit_runtime::clock::EpochClock;

    use super::*;

    #[tokio::test]
    async fn test_host_and_send_request_drive_router_in_process() {
        let ctx = TestHost::context();
        ctx.readiness
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .expect("probe ok");
        let readiness = ctx.readiness.handle();

        let app = Router::new().route(
            "/healthz",
            get(move || {
                let r = readiness.clone();
                async move {
                    if r.is_ready() {
                        (StatusCode::OK, "ready")
                    } else {
                        (StatusCode::SERVICE_UNAVAILABLE, "not-ready")
                    }
                }
            }),
        );

        let (status, _headers, body) = send_request(
            app.clone(),
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("send_request ok");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], b"ready");

        ctx.lifecycle.begin_shutdown();
        let (status2, _headers2, body2) = send_request(
            app,
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("send_request ok");
        assert_eq!(status2, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(&body2[..], b"not-ready");
    }

    #[tokio::test]
    async fn rich_test_host_supports_clock_builders_and_json_responses() {
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct EchoPayload {
            msg: String,
        }

        let app = AppBuilder::new()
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
            .with_liveness_route("/livez")
            .with_observation(ObservationConfig::new())
            .build();

        let host = TestHost::with_clock(app, 1_760_000_000_000);
        assert_eq!(host.clock().now_millis(), 1_760_000_000_000);
        host.advance_clock(Duration::from_secs(5));
        assert_eq!(host.clock().now_millis(), 1_760_000_005_000);

        let live = host.get("/livez").correlation_id("corr-live").send().await;
        assert_eq!(live.status(), StatusCode::OK);
        assert_eq!(live.correlation_id(), Some("corr-live"));
        assert!(live.text().expect("utf8").contains("ok"));

        let echoed = host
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
    async fn test_context_synchronizes_business_clock_observation_started_at_and_auth_expiry_without_double_observation()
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
        let codec = SignedTokenCodec::new("TOK1", b"test-signing-secret-32-bytes!!!!".to_vec())
            .expect("codec");
        let token = codec
            .encode(&AccessClaims {
                sub: "usr-42".to_owned(),
                exp: initial_secs + 60,
            })
            .expect("encode");

        let ctx = TestContext::new(initial_ms);
        let host = ctx.build_app(|ctx, app| {
            let state = AuthAppState {
                clock: ctx.clock().clone(),
                codec: codec.clone(),
            };
            let app = app
                .with_problem_policy(ProblemPolicy::new("urn:test:problem:"))
                .with_stack(HttpStack::default().with_trace(true))
                .with_readiness_route("/readyz", ctx.host().readiness.clone())
                .route(
                    "/protected",
                    get(
                        |State(state): State<AuthAppState>,
                         Extension(obs): Extension<ObservedContext>,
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
                            let now_secs = state.clock.now_secs();
                            let claims = state
                                .codec
                                .decode::<AccessClaims>(bearer, now_secs)
                                .map_err(|err| match err {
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
                                })?;
                            Ok::<_, ApiError>(Json(json!({
                                "sub": claims.sub,
                                "business_ms": state.clock.now_millis(),
                                "observed_started_at_ms": obs.started_at_ms,
                                "now_secs": now_secs,
                            })))
                        },
                    ),
                );
            (state, app)
        });

        // Initial request at t=0: token valid (exp = t + 60s), business and observation clocks agree.
        let r1 = host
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
        assert_eq!(host.metrics_snapshot(), Some(m1));

        // Advance clock by 59s -> still valid (59 < 60).
        ctx.advance_clock(Duration::from_secs(59));
        let r2 = host.get("/protected").bearer(&token).send().await;
        r2.assert_status(StatusCode::OK);
        let j2: Value = r2.json().expect("json");
        assert_eq!(j2["business_ms"], initial_ms + 59_000);
        assert_eq!(j2["observed_started_at_ms"], initial_ms + 59_000);

        // Advance 1 more second (total 60s == exp) -> token expires immediately and observation
        // started_at_ms advances in lockstep!
        ctx.advance_clock(Duration::from_secs(1));
        let r3 = host
            .get("/protected")
            .bearer(&token)
            .correlation_id("corr-expired")
            .send()
            .await;
        let problem = r3.assert_problem(StatusCode::UNAUTHORIZED, "TOKEN_EXPIRED");
        assert_eq!(problem.problem_type, "urn:test:problem:token_expired");
        assert_eq!(problem.correlation_id, "corr-expired");

        // HostContext readiness is also live and shared!
        host.get("/readyz")
            .send()
            .await
            .assert_status(StatusCode::SERVICE_UNAVAILABLE);
        ctx.host()
            .readiness
            .refresh_once(|| async { Ok::<(), &'static str>(()) })
            .await
            .expect("refresh");
        host.get("/readyz")
            .send()
            .await
            .assert_status(StatusCode::OK);

        // Total 5 requests -> exactly 5 counted, proving single observation layer.
        let m_final = ctx.metrics_snapshot();
        assert_eq!(m_final.requests_total, 5);
        assert_eq!(m_final.status_2xx, 3);
        assert_eq!(m_final.status_4xx, 1);
        assert_eq!(m_final.status_5xx, 1);
    }

    #[tokio::test]
    async fn all_http_verbs_headers_etag_idempotency_and_conditional_requests() {
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_for_route = Arc::clone(&reads);

        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx.build_stateless_app(|_ctx, app| {
            app.route(
                "/items",
                get(|| async { ReplyWithEtag::ok_version(json!({"list": true}), 1) })
                    .post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                        let replayed = headers
                            .get(HEADER_IDEMPOTENCY_KEY)
                            .and_then(|v| v.to_str().ok())
                            == Some("idem-replay");
                        ReplyWithEtag::created_version(body, 2)
                            .with_location("/items/2")
                            .with_idempotency_replayed(replayed)
                    })
                    .put(
                        |IfMatchVersion(v): IfMatchVersion, Json(body): Json<Value>| async move {
                            ReplyWithEtag::ok_version(
                                json!({"method": "PUT", "prev": v, "body": body}),
                                v + 1,
                            )
                        },
                    )
                    .patch(
                        |IfMatchVersion(v): IfMatchVersion, Json(body): Json<Value>| async move {
                            ReplyWithEtag::ok_version(
                                json!({"method": "PATCH", "prev": v, "body": body}),
                                v + 1,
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
                                &format_version_etag(7),
                                "text/plain",
                                Some(5),
                                None,
                                move || async move {
                                    reads.fetch_add(1, Ordering::SeqCst);
                                    Ok::<bytes::Bytes, ApiError>(bytes::Bytes::from_static(
                                        b"hello",
                                    ))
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
                                &format_version_etag(7),
                                "text/plain",
                                Some(5),
                                None,
                                move || async move {
                                    reads.fetch_add(1, Ordering::SeqCst);
                                    Ok::<bytes::Bytes, ApiError>(bytes::Bytes::from_static(
                                        b"hello",
                                    ))
                                },
                            )
                            .await
                        }
                    }
                }),
            )
        });

        // GET + ETag
        let g = host.get("/items").request_id("req-get-1").send().await;
        g.assert_status(StatusCode::OK);
        assert_eq!(g.etag(), Some("\"v1\""));
        assert_eq!(g.request_id(), Some("req-get-1"));
        assert!(!g.is_idempotency_replayed());

        // POST JSON + Idempotency-Replayed
        let p_fresh = host
            .post_json("/items", &json!({"name": "alpha"}))
            .expect("json")
            .idempotency_key("idem-new")
            .send()
            .await;
        p_fresh.assert_status(StatusCode::CREATED);
        assert_eq!(p_fresh.etag(), Some("\"v2\""));
        assert!(!p_fresh.is_idempotency_replayed());

        let p_replay = host
            .post_json("/items", &json!({"name": "alpha"}))
            .expect("json")
            .idempotency_key("idem-replay")
            .send()
            .await;
        p_replay.assert_status(StatusCode::CREATED);
        assert!(p_replay.is_idempotency_replayed());

        // PUT JSON + If-Match version
        let put_ok = host
            .put_json("/items", &json!({"name": "beta"}))
            .expect("json")
            .if_match_version(2)
            .send()
            .await;
        put_ok.assert_status(StatusCode::OK);
        assert_eq!(put_ok.etag(), Some("\"v3\""));

        // PATCH JSON + missing If-Match -> 428 Problem
        let patch_missing = host
            .patch_json("/items", &json!({"name": "gamma"}))
            .expect("json")
            .send()
            .await;
        patch_missing.assert_problem(StatusCode::PRECONDITION_REQUIRED, "PRECONDITION_REQUIRED");

        // PATCH JSON + If-Match version
        let patch_ok = host
            .patch_json("/items", &json!({"name": "gamma"}))
            .expect("json")
            .if_match_version(3)
            .send()
            .await;
        patch_ok.assert_status(StatusCode::OK);
        assert_eq!(patch_ok.etag(), Some("\"v4\""));

        // DELETE & OPTIONS
        host.delete("/items")
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        let opt = host.options("/items").send().await;
        opt.assert_status(StatusCode::NO_CONTENT);
        assert!(opt.header_str("allow").expect("allow").contains("PATCH"));

        // HEAD & GET with If-None-Match (304 skips read)
        let h = host.head("/blob").send().await;
        h.assert_status(StatusCode::OK);
        assert_eq!(h.etag(), Some("\"v7\""));
        assert!(h.bytes().is_empty());
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        let r304 = host.get("/blob").if_none_match("W/\"v7\"").send().await;
        r304.assert_status(StatusCode::NOT_MODIFIED);
        assert_eq!(reads.load(Ordering::SeqCst), 0);

        let r200 = host.get("/blob").if_none_match("\"v6\"").send().await;
        r200.assert_status(StatusCode::OK);
        assert_eq!(r200.text().expect("utf8"), "hello");
        assert_eq!(reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cookie_jar_persists_paths_expires_with_clock_and_clears_same_origin_cookies() {
        let ctx = TestContext::new(1_760_000_000_000).with_cookies();
        let host = ctx.build_stateless_app(|_ctx, app| {
            app.route(
                "/login",
                post(|| async {
                    let attrs = HostCookieAttributes::new().with_max_age_secs(120);
                    let set_sid = set_host_cookie_header("__Host-sid", "sess_abc=1", &attrs)
                        .expect("cookie header");
                    let mut resp =
                        (StatusCode::OK, Json(json!({"logged_in": true}))).into_response();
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

        host.post("/login")
            .send()
            .await
            .assert_status(StatusCode::OK);

        let jar = host.cookie_jar().expect("jar attached");
        assert_eq!(jar.get("__Host-sid").as_deref(), Some("sess_abc=1"));
        assert_eq!(jar.get("scoped").as_deref(), Some("api-only"));

        // `/api/me` receives both cookies plus an explicit `.cookie(...)` override.
        let api_me: Value = host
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
        let other: Value = host
            .get("/other")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("json");
        assert_eq!(other["sid"], "sess_abc=1");
        assert!(other["scoped"].is_null());

        // `.without_cookie_jar()` sends anonymous request without mutating jar.
        let anon: Value = host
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
        let after_61s: Value = host.get("/api/me").send().await.json().expect("json");
        assert_eq!(after_61s["sid"], "sess_abc=1");
        assert!(after_61s["scoped"].is_null());

        // Logout clears `__Host-sid` via `Max-Age=0`.
        host.post("/logout")
            .send()
            .await
            .assert_status(StatusCode::NO_CONTENT);
        assert_eq!(jar.get("__Host-sid"), None);
        let after_logout: Value = host.get("/api/me").send().await.json().expect("json");
        assert!(after_logout["sid"].is_null());
    }

    #[tokio::test]
    async fn csrf_explicit_header_and_custom_policy_strategy_work_without_auth_feature() {
        let ctx = TestContext::new(1_760_000_000_000);

        // 1. Default explicit header mode (`with_csrf` sets `x-csrf-token`).
        let host = ctx.build_stateless_app(|_ctx, app| {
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

        host.post("/submit")
            .cookie("csrf_tok", "tok-123")
            .with_csrf("tok-123")
            .send()
            .await
            .assert_status(StatusCode::OK);

        host.post("/submit")
            .cookie("csrf_tok", "tok-123")
            .with_csrf("wrong")
            .send()
            .await
            .assert_problem(StatusCode::FORBIDDEN, "CSRF_MISMATCH");

        // 2. Custom policy strategy with custom header name, auto-attached cookie, and error path.
        let custom_host = host.with_csrf_config(
            TestCsrfConfig::custom(|c| {
                if c.is_empty() {
                    Err("empty cookie binding".to_owned())
                } else {
                    Ok(format!("sig:{c}"))
                }
            })
            .with_header_name(HeaderName::from_static("x-custom-csrf"))
            .with_session_cookie("sid")
            .with_origin("https://app.example.com"),
        );

        let err = custom_host
            .post("/submit")
            .with_csrf("")
            .try_send()
            .await
            .expect_err("empty binding must surface Csrf error");
        assert!(matches!(err, TestResponseError::Csrf(msg) if msg.contains("empty")));
    }

    #[cfg(feature = "auth")]
    #[tokio::test]
    async fn csrf_auth_policy_strategy_and_cookie_jar_pass_csrf_origin_guard_end_to_end() {
        use svrkit_http::protocol::OriginTlsPolicy;
        use svrkit_http::security::{CsrfOriginGuardConfig, CsrfPolicy, with_csrf_origin_guard};

        const SESSION_COOKIE_VAL: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        let policy = CsrfPolicy::sha256_domain("app:web:csrf:v1").expect("policy");
        let guard_cfg = CsrfOriginGuardConfig::new(
            &["https://app.example.com"],
            OriginTlsPolicy::RequireHttps,
            "__Host-session",
            policy.clone(),
        )
        .expect("guard cfg");

        let ctx = TestContext::new(1_760_000_000_000)
            .with_cookies()
            .with_csrf_config(
                TestCsrfConfig::from_policy(policy.clone())
                    .with_session_cookie("__Host-session")
                    .with_origin("https://app.example.com"),
            );

        let host = ctx.build_router(|_ctx, obs| {
            let guarded = with_csrf_origin_guard(
                Router::new().route("/mutate", post(|| async { (StatusCode::OK, "mutated") })),
                guard_cfg,
            );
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
            AppBuilder::new()
                .merge(login)
                .merge(guarded)
                .with_observation(obs)
                .build()
        });

        // Login stores `__Host-session` in CookieJar.
        host.post("/login")
            .send()
            .await
            .assert_status(StatusCode::OK);

        // Using `with_csrf_from_jar` automatically derives CSRF header + Origin and passes guard!
        host.post("/mutate")
            .with_csrf_from_jar("__Host-session")
            .send()
            .await
            .assert_status(StatusCode::OK);

        // Direct `with_csrf(SESSION_COOKIE_VAL)` also passes guard.
        host.post("/mutate")
            .with_csrf(SESSION_COOKIE_VAL)
            .send()
            .await
            .assert_status(StatusCode::OK);

        // Wrong Origin rejected with 403 ORIGIN_NOT_ALLOWED.
        host.post("/mutate")
            .with_csrf(SESSION_COOKIE_VAL)
            .origin("https://evil.example.com")
            .send()
            .await
            .assert_problem(StatusCode::FORBIDDEN, "ORIGIN_NOT_ALLOWED");

        // Tampered explicit CSRF header rejected with 403 CSRF_INVALID.
        host.post("/mutate")
            .cookie("__Host-session", SESSION_COOKIE_VAL)
            .origin("https://app.example.com")
            .with_csrf_header(DEFAULT_CSRF_HEADER, "tampered-token")
            .send()
            .await
            .assert_problem(StatusCode::FORBIDDEN, "CSRF_INVALID");

        // Invalid session cookie binding fails cleanly in `try_send` and `with_csrf_policy`.
        let bad_err = host
            .post("/mutate")
            .with_csrf("too-short")
            .try_send()
            .await
            .expect_err("invalid binding");
        assert!(matches!(bad_err, TestResponseError::Csrf(_)));
        assert!(
            host.post("/mutate")
                .with_csrf_policy(&policy, "too-short")
                .is_err()
        );
    }

    #[tokio::test]
    async fn sse_multiline_parsing_streaming_limits_and_active_disconnect_cancellation() {
        let (cancelled_tx, cancelled_rx) = tokio::sync::oneshot::channel::<()>();
        let cancelled_slot = Arc::new(tokio::sync::Mutex::new(Some(cancelled_tx)));
        let sse_clock = ManualSseClock::fixed_millis(1_760_000_000_000);
        let sse_clock_for_route = sse_clock.clone();

        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx.build_stateless_app(|_ctx, app| {
            app.route(
                "/sse/finite",
                get(|| async {
                    spawn_sse_response(SseConfig::with_capacity(4), |tx, _cancel| async move {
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
                            let cfg = SseConfig::with_capacity(4)
                                .with_heartbeat(Duration::from_secs(5))
                                .with_clock(SseClock::Manual(sse_clock));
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
        let finite = host.get("/sse/finite").send().await;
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
        //    comment, hit timeout when idle, and actively Drop to trigger producer CancelToken!
        let mut stream = host.get("/sse/live").send_stream().await;
        stream.assert_status(StatusCode::OK);

        let first = stream
            .read_sse_frames(SseReadLimits::new(1, 4096, Duration::from_secs(1)))
            .await
            .expect("first frame");
        assert_eq!(
            first,
            vec![SseFrame::event("tick", "alpha\nbeta").with_id("10")]
        );

        // Trigger deterministic heartbeat and read as `SseItem::Comment`.
        let wake = tokio::spawn({
            let sse_clock = sse_clock.clone();
            async move {
                tokio::task::yield_now().await;
                sse_clock.advance(Duration::from_secs(5));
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

        // Drop active stream early -> server producer `CancelToken` fires promptly!
        drop(stream);
        tokio::time::timeout(Duration::from_secs(1), cancelled_rx)
            .await
            .expect("cancel token must fire promptly on stream drop")
            .expect("oneshot ok");
    }

    #[tokio::test]
    async fn sequenced_sse_hub_disconnect_and_last_event_id_replay_via_test_host() {
        let hub = SequencedSseHub::new(8);
        let hub_for_route = hub.clone();

        let host = TestContext::new(1_760_000_000_000).build_stateless_app(|_ctx, app| {
            app.route(
                "/events",
                get(move |headers: HeaderMap| {
                    let hub = hub_for_route.clone();
                    async move {
                        let last_id = headers
                            .get("last-event-id")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok());
                        let cfg = SseConfig::with_capacity(4);
                        let sub = hub.subscribe(last_id, &cfg);
                        spawn_sequenced_sse_response(cfg, sub)
                    }
                }),
            )
        });

        let mut s1 = host.get("/events").send_stream().await;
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
        let mut s2 = host.get("/events").last_event_id(1).send_stream().await;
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
        let host = TestContext::new(1_760_000_000_000)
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
        let overflow = host
            .get("/large")
            .try_send()
            .await
            .expect_err("must reject oversized body");
        assert!(matches!(
            overflow,
            TestResponseError::BodyTooLarge { limit: 32 }
        ));

        // Per-request override permits reading when explicitly raised.
        let ok_large = host
            .get("/large")
            .max_response_bytes(256)
            .try_send()
            .await
            .expect("within raised bound");
        assert_eq!(ok_large.bytes().len(), 128);

        // Stream byte limit rejects oversized chunks cleanly.
        let mut stream = host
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
        let plain = host.get("/plain").send().await;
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

        let bad_json = host.get("/bad-problem-json").send().await;
        assert!(matches!(
            bad_json.check_problem(StatusCode::BAD_REQUEST, "ANY"),
            Err(TestAssertionError::InvalidProblemJson { .. })
        ));

        let prob = host.get("/problem").max_response_bytes(1024).send().await;
        let doc = prob.assert_problem(StatusCode::CONFLICT, "STATE_CONFLICT");
        assert_eq!(doc.code, "STATE_CONFLICT");
        assert!(matches!(
            prob.check_problem(StatusCode::CONFLICT, "OTHER_CODE"),
            Err(TestAssertionError::ProblemCodeMismatch { .. })
        ));

        // Invalid UTF-8 SSE body reports `SseParseError::InvalidUtf8`.
        let bad_utf8 = host.get("/bad-utf8").send().await;
        assert!(matches!(
            bad_utf8.sse_frames(),
            Err(SseParseError::InvalidUtf8(_))
        ));

        // `read_sse_frames` enforces `SseReadLimits::max_bytes` on incremental reads.
        let sse_host = TestContext::new(1_760_000_000_000).build_stateless_app(|_ctx, app| {
            app.route(
                "/big-sse",
                get(|| async {
                    spawn_sse_response(SseConfig::with_capacity(2), |tx, _cancel| async move {
                        let _ = tx.send(SseFrame::data("a".repeat(64))).await;
                    })
                }),
            )
        });
        let mut big_stream = sse_host.get("/big-sse").send_stream().await;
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
        let ctx = TestContext::new(1_760_000_000_000);
        let host = ctx
            .build_app_async(|ctx, app| async move {
                ctx.host()
                    .readiness
                    .refresh_once(|| async { Ok::<(), &'static str>(()) })
                    .await
                    .expect("ready");
                let clock = ctx.clock().clone();
                let app = app
                    .with_readiness_route("/ready", ctx.host().readiness.clone())
                    .route(
                        "/ts",
                        get(move || async move { clock.now_millis().to_string() }),
                    );
                ((), app)
            })
            .await;

        host.get("/ready")
            .send()
            .await
            .assert_status(StatusCode::OK);
        assert!(ctx.set_clock_millis(1_760_000_123_000));
        let ts = host.get("/ts").send().await;
        assert_eq!(ts.text().expect("utf8"), "1760000123000");

        // CookieJar host matching, `__Host-` invariants, and RFC 9110 `Expires` clearing.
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
        jar.store_from_headers_at(&headers, 1_700_000_000);
        assert_eq!(jar.get("ok").as_deref(), Some("1"));
        assert_eq!(jar.get("foreign"), None);
        assert_eq!(jar.get("__Host-bad"), None);
        assert_eq!(jar.get_at("temp", 1_700_000_000).as_deref(), Some("4"));
        assert_eq!(jar.get_at("temp", 1_735_689_600), None);

        // Clearing via epoch Expires=1970 removes cookie immediately.
        let mut clear_hdrs = HeaderMap::new();
        clear_hdrs.insert(
            header::SET_COOKIE,
            HeaderValue::from_static("ok=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        jar.store_from_headers_at(&clear_hdrs, 1_700_000_000);
        assert_eq!(jar.get("ok"), None);
    }

    #[tokio::test]
    #[should_panic(expected = "expected ProblemDocument code")]
    async fn assert_problem_panics_with_helpful_message_on_code_mismatch() {
        let host = TestContext::new(1_760_000_000_000).build_stateless_app(|_ctx, app| {
            app.route(
                "/err",
                get(|| async {
                    ApiError::new(ApplicationError::not_found("ITEM_MISSING", "Missing"))
                }),
            )
        });
        let resp = host.get("/err").send().await;
        let _ = resp.assert_problem(StatusCode::NOT_FOUND, "WRONG_CODE");
    }
}

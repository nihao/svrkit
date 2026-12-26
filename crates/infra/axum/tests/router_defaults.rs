#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::BodyExt as _;
use svrkit_axum::headers::PROBLEM_JSON_CONTENT_TYPE;
use svrkit_axum::health::health_router;
use svrkit_axum::middleware::admission::ConcurrencyBudget;
use svrkit_axum::middleware::{HstsConfig, SecurityHeadersConfig};
use svrkit_axum::response::{SseConfig, SseFrame, spawn_sse_response};
use svrkit_axum::routing::{RouteGroup, RouterBuilder};
use svrkit_axum::stack::{DEFAULT_MAX_BODY_BYTES, HttpDefaults};
use svrkit_runtime::{Lifecycle, ReadinessRegistry};
use tokio::sync::{Barrier, Notify};
use tower::ServiceExt as _;

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("valid JSON body")
}

fn is_problem_json(resp: &axum::response::Response) -> bool {
    resp.headers().get(header::CONTENT_TYPE)
        == Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
}

#[tokio::test]
async fn new_and_default_enable_1mib_limit_security_headers_and_problem_fallbacks() {
    for app in [
        RouterBuilder::new()
            .route(
                "/echo",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route("/only-get", get(|| async { "ok" }))
            .route(
                "/custom-header",
                get(|| async { ([(header::X_FRAME_OPTIONS, "SAMEORIGIN")], "custom") }),
            )
            .build(),
        RouterBuilder::default()
            .route(
                "/echo",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route("/only-get", get(|| async { "ok" }))
            .route(
                "/custom-header",
                get(|| async { ([(header::X_FRAME_OPTIONS, "SAMEORIGIN")], "custom") }),
            )
            .build(),
    ] {
        // 1 MiB exact body accepted + default security headers attached.
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .body(Body::from(vec![b'a'; DEFAULT_MAX_BODY_BYTES]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(
            ok.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("DENY"))
        );
        assert_eq!(
            ok.headers().get(header::REFERRER_POLICY),
            Some(&HeaderValue::from_static("no-referrer"))
        );
        assert!(
            ok.headers()
                .get(header::STRICT_TRANSPORT_SECURITY)
                .is_none()
        );

        // Per-route header override is preserved while remaining default security headers apply.
        let custom = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/custom-header")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(custom.status(), StatusCode::OK);
        assert_eq!(
            custom.headers().get(header::X_FRAME_OPTIONS),
            Some(&HeaderValue::from_static("SAMEORIGIN"))
        );
        assert_eq!(
            custom.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );

        // 1 MiB + 1 byte rejected with 413 Problem JSON + default security headers.
        let too_large = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/echo")
                    .body(Body::from(vec![b'a'; DEFAULT_MAX_BODY_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(is_problem_json(&too_large));
        assert_eq!(
            too_large.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(body_json(too_large).await["code"], "PAYLOAD_TOO_LARGE");

        // Implicit 404 Problem JSON fallback.
        let not_found = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/missing")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        assert!(is_problem_json(&not_found));
        assert_eq!(
            not_found.headers().get(header::X_CONTENT_TYPE_OPTIONS),
            Some(&HeaderValue::from_static("nosniff"))
        );
        assert_eq!(body_json(not_found).await["code"], "ROUTE_NOT_FOUND");

        // Implicit 405 Problem JSON fallback preserving RFC 9110 Allow header.
        let method_not_allowed = app
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri("/only-get")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(method_not_allowed.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(is_problem_json(&method_not_allowed));
        assert!(
            method_not_allowed
                .headers()
                .get(header::ALLOW)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("GET")
        );
        assert_eq!(
            body_json(method_not_allowed).await["code"],
            "METHOD_NOT_ALLOWED"
        );
    }
}

#[tokio::test]
async fn bare_disables_recommended_middleware_and_fallbacks_while_leaving_axum_extractor_defaults()
{
    const ONE_AND_A_HALF_MIB: usize = DEFAULT_MAX_BODY_BYTES + (512 * 1024);
    const TWO_AND_A_HALF_MIB: usize = (2 * 1024 * 1024) + (512 * 1024);

    let app = RouterBuilder::bare()
        .route(
            "/echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route(
            "/native-unlimited",
            post(|body: Bytes| async move { body.len().to_string() })
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/only-get", get(|| async { "ok" }))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(60)).await;
                "slow-ok"
            }),
        )
        .build();

    // 1.5 MiB succeeds (proving HttpDefaults' 1 MiB limit is NOT installed on bare()).
    let mid_body = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/echo")
                .body(Body::from(vec![b'b'; ONE_AND_A_HALF_MIB]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mid_body.status(), StatusCode::OK);
    // No default security headers on bare().
    assert!(
        mid_body
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .is_none()
    );
    assert!(mid_body.headers().get(header::X_FRAME_OPTIONS).is_none());
    assert!(mid_body.headers().get(header::REFERRER_POLICY).is_none());

    // 2.5 MiB on native Bytes extractor hits Axum's built-in 2 MiB DefaultBodyLimit (plain 413,
    // NOT svrkit Problem JSON), while native DefaultBodyLimit::disable() passes.
    let axum_limit = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/echo")
                .body(Body::from(vec![b'b'; TWO_AND_A_HALF_MIB]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(axum_limit.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(!is_problem_json(&axum_limit));

    let native_unlimited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/native-unlimited")
                .body(Body::from(vec![b'b'; TWO_AND_A_HALF_MIB]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(native_unlimited.status(), StatusCode::OK);

    // No implicit timeout on bare().
    let slow = app
        .clone()
        .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(slow.status(), StatusCode::OK);

    // No implicit Problem JSON fallbacks on bare() (raw empty Axum 404 & 405).
    let raw_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_404.status(), StatusCode::NOT_FOUND);
    assert!(!is_problem_json(&raw_404));
    assert!(to_bytes(raw_404.into_body(), 64).await.unwrap().is_empty());

    let raw_405 = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/only-get")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_405.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(!is_problem_json(&raw_405));
    assert!(
        raw_405
            .headers()
            .get(header::ALLOW)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("GET")
    );
    assert!(to_bytes(raw_405.into_body(), 64).await.unwrap().is_empty());
}

#[tokio::test]
async fn independent_overrides_disabling_and_timeout_vs_streaming_body_lifecycle() {
    // 1. Timeout covers time-to-response-headers only, NOT post-header streaming body duration.
    let timeout_app = RouterBuilder::new()
        .route(
            "/slow-headers",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(90)).await;
                "too-late"
            }),
        )
        .route(
            "/stream-slow-body",
            get(|| async {
                spawn_sse_response(SseConfig::with_capacity(2), |tx, _cancel| async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let _ = tx.send(SseFrame::data("after-header-timeout")).await;
                })
            }),
        )
        .with_defaults(
            HttpDefaults::default()
                .with_request_timeout(Some((
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_millis(25),
                )))
                .with_security_headers(None),
        )
        .with_problem_fallbacks(false)
        .build();

    let timed_out = timeout_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/slow-headers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(is_problem_json(&timed_out));
    assert!(
        timed_out
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .is_none()
    );
    assert_eq!(body_json(timed_out).await["code"], "REQUEST_TIMEOUT");

    let stream_resp = timeout_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/stream-slow-body")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut stream_body = stream_resp.into_body();
    let frame = stream_body
        .frame()
        .await
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(&frame[..], b"data: after-header-timeout\n\n");

    // Problem fallbacks explicitly disabled on new().
    let raw_404 = timeout_app
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_404.status(), StatusCode::NOT_FOUND);
    assert!(!is_problem_json(&raw_404));

    // 2. Explicit with_security_headers / without_security_headers take precedence over HttpDefaults
    // regardless of call order, and bare() allows independent opt-in.
    let custom_sec = SecurityHeadersConfig::new().with_hsts(HstsConfig::new(86_400));

    let sec_before_defaults = RouterBuilder::new()
        .route("/ping", get(|| async { "ok" }))
        .with_security_headers(custom_sec.clone())
        .with_defaults(HttpDefaults::default().with_trace(false))
        .build();
    let r = sec_before_defaults
        .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        r.headers().get(header::STRICT_TRANSPORT_SECURITY),
        Some(&HeaderValue::from_static(
            "max-age=86400; includeSubDomains"
        ))
    );

    let without_sec = RouterBuilder::new()
        .route("/ping", get(|| async { "ok" }))
        .without_security_headers()
        .build();
    let r = without_sec
        .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert!(r.headers().get(header::X_CONTENT_TYPE_OPTIONS).is_none());
    assert!(r.headers().get(header::X_FRAME_OPTIONS).is_none());

    let bare_opt_in = RouterBuilder::bare()
        .route("/ping", get(|| async { "ok" }))
        .with_security_headers(custom_sec)
        .with_problem_fallbacks(true)
        .build();
    let r_ok = bare_opt_in
        .clone()
        .oneshot(Request::builder().uri("/ping").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(
        r_ok.headers().get(header::STRICT_TRANSPORT_SECURITY),
        Some(&HeaderValue::from_static(
            "max-age=86400; includeSubDomains"
        ))
    );
    let r_404 = bare_opt_in
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_404.status(), StatusCode::NOT_FOUND);
    assert!(is_problem_json(&r_404));
}

#[derive(Clone)]
struct AppState {
    label: &'static str,
}

#[tokio::test]
async fn group_none_disabling_and_overrides_work_consistently_across_stateful_and_stateless() {
    const TWO_AND_A_HALF_MIB: usize = (2 * 1024 * 1024) + (512 * 1024);

    let make_unlimited_group = || {
        RouteGroup::<AppState>::new("/unlimited")
            .route(
                "/upload",
                post(|State(st): State<AppState>, body: Bytes| async move {
                    format!("{}:{}", st.label, body.len())
                }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    "slow-allowed"
                }),
            )
            .with_max_body_bytes(None)
            .with_request_timeout(None)
    };

    let make_strict_group = || {
        RouteGroup::<AppState>::new("/strict")
            .route(
                "/echo",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    "too-slow"
                }),
            )
            .with_max_body_bytes(Some(16))
            .with_request_timeout(Some((
                StatusCode::GATEWAY_TIMEOUT,
                Duration::from_millis(20),
            )))
    };

    let global_defaults = || {
        HttpDefaults::default().with_request_timeout(Some((
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_millis(30),
        )))
    };

    let app_build_with_state = RouterBuilder::<AppState>::new()
        .route(
            "/default-echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .merge_stateless(Router::new().route(
            "/default-slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                "too-slow"
            }),
        ))
        .group(make_unlimited_group())
        .group(make_strict_group())
        .with_defaults(global_defaults())
        .build_with_state(AppState { label: "st" });

    let app_via_with_state = RouterBuilder::<AppState>::new()
        .route(
            "/default-echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .merge_stateless(Router::new().route(
            "/default-slow",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                "too-slow"
            }),
        ))
        .group(make_unlimited_group())
        .group(make_strict_group())
        .with_defaults(global_defaults())
        .with_state(AppState { label: "st" })
        .build();

    for app in [app_build_with_state, app_via_with_state] {
        // Group with None body limit & None timeout bypasses 1 MiB, Axum 2 MiB, and 30ms timeout.
        let big_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/unlimited/upload")
                    .body(Body::from(vec![b'u'; TWO_AND_A_HALF_MIB]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(big_ok.status(), StatusCode::OK);
        let body = to_bytes(big_ok.into_body(), 64).await.unwrap();
        assert_eq!(&body[..], format!("st:{TWO_AND_A_HALF_MIB}").as_bytes());

        let slow_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/unlimited/slow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(slow_ok.status(), StatusCode::OK);

        // Strict group overrides global 1 MiB -> 16B and 408/30ms -> 504/20ms.
        let strict_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/strict/echo")
                    .body(Body::from("0123456789abcdefX"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(strict_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(is_problem_json(&strict_413));

        let strict_504 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/strict/slow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(strict_504.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(is_problem_json(&strict_504));
        assert_eq!(body_json(strict_504).await["code"], "INTERNAL_ERROR");

        // Ungrouped routes retain global 1 MiB limit and 408/30ms timeout (no leakage).
        let ungrouped_413 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/default-echo")
                    .body(Body::from(vec![b'd'; DEFAULT_MAX_BODY_BYTES + 1]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ungrouped_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(is_problem_json(&ungrouped_413));

        let ungrouped_408 = app
            .oneshot(
                Request::builder()
                    .uri("/default-slow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ungrouped_408.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(is_problem_json(&ungrouped_408));
    }
}

#[tokio::test(start_paused = true)]
async fn default_15s_header_timeout_fires_on_new_and_default_but_not_on_bare() {
    for app in [
        RouterBuilder::new()
            .route(
                "/under",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    "ok"
                }),
            )
            .route(
                "/over",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    "too-late"
                }),
            )
            .build(),
        RouterBuilder::default()
            .route(
                "/under",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    "ok"
                }),
            )
            .route(
                "/over",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(20)).await;
                    "too-late"
                }),
            )
            .build(),
    ] {
        let under = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/under")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(under.status(), StatusCode::OK);

        let over = app
            .oneshot(Request::builder().uri("/over").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(over.status(), StatusCode::REQUEST_TIMEOUT);
        assert!(is_problem_json(&over));
        assert_eq!(body_json(over).await["code"], "REQUEST_TIMEOUT");
    }

    let bare = RouterBuilder::bare()
        .route(
            "/over",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(20)).await;
                "bare-ok"
            }),
        )
        .build();
    let bare_resp = bare
        .oneshot(Request::builder().uri("/over").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(bare_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn default_max_in_flight_saturates_with_503_retry_after_releases_and_exempts_health_probes() {
    let entered = Arc::new(Barrier::new(3));
    let release = Arc::new(Notify::new());

    let lifecycle = Lifecycle::default();
    let registry = ReadinessRegistry::new(lifecycle.signal());
    registry
        .register_critical("db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register probe");
    let _ = registry.refresh_all().await;

    let entered_route = Arc::clone(&entered);
    let release_route = Arc::clone(&release);
    let app = RouterBuilder::new()
        .route(
            "/work",
            get(move || {
                let entered = Arc::clone(&entered_route);
                let release = Arc::clone(&release_route);
                async move {
                    entered.wait().await;
                    release.notified().await;
                    "done"
                }
            }),
        )
        .route("/fast", get(|| async { "ok" }))
        .merge_stateless(health_router("demo-api", "0.4.0", registry))
        .with_defaults(
            HttpDefaults::default()
                .with_max_in_flight(Some(2))
                .with_trace(false),
        )
        .build();

    let h1 = tokio::spawn({
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri("/work").body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    });
    let h2 = tokio::spawn({
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri("/work").body(Body::empty()).unwrap())
                .await
                .unwrap()
        }
    });

    // Wait until both permits are actively held inside the handler.
    entered.wait().await;

    // 3rd request is immediately shed with 503 SERVICE_NOT_READY + Retry-After + no-store.
    let shed = app
        .clone()
        .oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_problem_json(&shed));
    assert_eq!(
        shed.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );
    assert_eq!(
        shed.headers().get(header::CACHE_CONTROL),
        Some(&HeaderValue::from_static("no-store"))
    );
    assert_eq!(
        shed.headers().get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
    );
    assert_eq!(body_json(shed).await["code"], "SERVICE_NOT_READY");

    // Health probes remain exempt and return 200 OK even while global concurrency is saturated.
    let live = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::OK);

    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    // Release both in-flight requests and drain their response bodies so permits drop.
    release.notify_waiters();
    let r1 = h1.await.unwrap();
    let r2 = h2.await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r2.status(), StatusCode::OK);
    let _ = to_bytes(r1.into_body(), 64).await.unwrap();
    let _ = to_bytes(r2.into_body(), 64).await.unwrap();

    // Permits are now released and normal traffic succeeds again.
    let after = app
        .oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(after.status(), StatusCode::OK);
}

#[tokio::test]
async fn global_max_in_flight_releases_permit_when_request_future_is_dropped_mid_flight() {
    let entered = Arc::new(Notify::new());
    let entered_route = Arc::clone(&entered);

    let app = RouterBuilder::new()
        .route(
            "/hang",
            get(move || {
                let entered = Arc::clone(&entered_route);
                async move {
                    entered.notify_one();
                    std::future::pending::<&'static str>().await
                }
            }),
        )
        .route("/fast", get(|| async { "ok" }))
        .with_defaults(
            HttpDefaults::default()
                .with_max_in_flight(Some(1))
                .with_trace(false),
        )
        .build();

    let inflight = tokio::spawn({
        let app = app.clone();
        async move {
            let _ = app
                .oneshot(Request::builder().uri("/hang").body(Body::empty()).unwrap())
                .await;
        }
    });
    entered.notified().await;

    // Saturated while the single request is in-flight.
    let shed = app
        .clone()
        .oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Abort / drop the in-flight request future mid-flight: RAII permit must drop immediately.
    inflight.abort();
    let _ = inflight.await;

    let recovered = app
        .oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
}

#[tokio::test]
async fn bare_and_max_in_flight_none_disable_global_concurrency_guardrail() {
    for app in [
        RouterBuilder::bare()
            .route("/fast", get(|| async { "ok" }))
            .build(),
        RouterBuilder::new()
            .route("/fast", get(|| async { "ok" }))
            .with_defaults(
                HttpDefaults::default()
                    .with_max_in_flight(None)
                    .with_trace(false),
            )
            .build(),
    ] {
        let mut handles = Vec::new();
        for _ in 0..8 {
            let app = app.clone();
            handles.push(tokio::spawn(async move {
                app.oneshot(Request::builder().uri("/fast").body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }));
        }
        for handle in handles {
            assert_eq!(handle.await.unwrap(), StatusCode::OK);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn route_group_concurrency_budget_and_header_timeout_have_deterministic_503_vs_408_semantics()
{
    let budget = ConcurrencyBudget::new(1);
    let app = RouterBuilder::new()
        .group(
            RouteGroup::new("/work")
                .route(
                    "/slow",
                    get(|| async {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        "too-slow"
                    }),
                )
                .route("/fast", get(|| async { "ok" }))
                // acquire_timeout (60ms) > request_timeout (25ms): because concurrency_budget sits
                // outside header_timeout, admission exhaustion deterministically returns 503
                // instead of racing with 408.
                .with_concurrency_budget_timeout(budget.clone(), Duration::from_millis(60))
                .with_request_timeout(Some((
                    StatusCode::REQUEST_TIMEOUT,
                    Duration::from_millis(25),
                ))),
        )
        .with_defaults(HttpDefaults::default().with_trace(false))
        .build();

    // Hold the single permit so admission times out at 60ms -> deterministic 503 + Retry-After.
    let held = budget.try_acquire().expect("acquire sole slot");
    let rejected = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/work/fast")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_problem_json(&rejected));
    assert_eq!(
        rejected.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );
    assert_eq!(body_json(rejected).await["code"], "SERVICE_NOT_READY");

    // Release the slot: slow handler is admitted and deterministically hits inner 408 at 25ms.
    drop(held);
    let timed_out = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/work/slow")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
    assert!(is_problem_json(&timed_out));
    assert_eq!(body_json(timed_out).await["code"], "REQUEST_TIMEOUT");

    // Once the 408 response body is consumed/dropped, the concurrency slot is released cleanly.
    let recovered = app
        .oneshot(
            Request::builder()
                .uri("/work/fast")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
}

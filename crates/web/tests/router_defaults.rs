use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::BodyExt as _;
use serde::Deserialize;
use svrkit_core::runtime::{Lifecycle, ReadinessRegistry};
use svrkit_web::extract::{Json, Path, Query};
use svrkit_web::layer::ConcurrencyBudget;
use svrkit_web::layer::{HstsConfig, SecurityHeadersConfig};
use svrkit_web::protocol::PROBLEM_JSON_CONTENT_TYPE;
use svrkit_web::protocol::SseFrame;
use svrkit_web::response::{SseConfig, spawn_sse_response};
use svrkit_web::routing::{DEFAULT_MAX_BODY_BYTES, HttpPolicyConfig, RouterPolicyExt as _};
use tokio::sync::{Barrier, Notify};
use tower::ServiceExt as _;

async fn body_json(
    resp: axum::response::Response,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn is_problem_json(resp: &axum::response::Response) -> bool {
    resp.headers().get(header::CONTENT_TYPE)
        == Some(&HeaderValue::from_static(PROBLEM_JSON_CONTENT_TYPE))
}

#[tokio::test]
async fn default_policy_enables_1mib_limit_security_headers_and_problem_fallbacks()
-> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route(
            "/echo",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route("/only-get", get(|| async { "ok" }))
        .route(
            "/custom-header",
            get(|| async { ([(header::X_FRAME_OPTIONS, "SAMEORIGIN")], "custom") }),
        )
        .with_http_policy(HttpPolicyConfig::default());

    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/echo")
                .body(Body::from(vec![b'a'; DEFAULT_MAX_BODY_BYTES]))?,
        )
        .await?;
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

    let custom = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/custom-header")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(custom.status(), StatusCode::OK);
    assert_eq!(
        custom.headers().get(header::X_FRAME_OPTIONS),
        Some(&HeaderValue::from_static("SAMEORIGIN"))
    );

    let too_large = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/echo")
                .body(Body::from(vec![b'a'; DEFAULT_MAX_BODY_BYTES + 1]))?,
        )
        .await?;
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(is_problem_json(&too_large));
    assert_eq!(
        body_json(too_large)
            .await?
            .get("code")
            .and_then(|v| v.as_str()),
        Some("PAYLOAD_TOO_LARGE")
    );

    let not_found = app
        .clone()
        .oneshot(Request::builder().uri("/missing").body(Body::empty())?)
        .await?;
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    assert!(is_problem_json(&not_found));
    assert_eq!(
        body_json(not_found)
            .await?
            .get("code")
            .and_then(|v| v.as_str()),
        Some("ROUTE_NOT_FOUND")
    );

    let method_not_allowed = app
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/only-get")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(method_not_allowed.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert!(is_problem_json(&method_not_allowed));
    let allow = method_not_allowed
        .headers()
        .get(header::ALLOW)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing Allow header")?;
    assert!(allow.contains("GET"));
    assert_eq!(
        body_json(method_not_allowed)
            .await?
            .get("code")
            .and_then(|v| v.as_str()),
        Some("METHOD_NOT_ALLOWED")
    );
    Ok(())
}

#[tokio::test]
async fn timeout_covers_headers_only_and_security_headers_override_cleanly()
-> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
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
                spawn_sse_response(SseConfig::new(2), |tx, _cancel| async move {
                    tokio::time::sleep(Duration::from_millis(90)).await;
                    let _ = tx.send(SseFrame::data("after-header-timeout")).await;
                })
            }),
        )
        .with_http_policy({
            let mut sec = SecurityHeadersConfig::new();
            sec.hsts = Some(HstsConfig::new(86_400));
            let mut hp = HttpPolicyConfig::default();
            hp.request_timeout = Some((StatusCode::REQUEST_TIMEOUT, Duration::from_millis(25)));
            hp.security_headers = Some(sec);
            hp
        });

    let timed_out = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/slow-headers")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(timed_out.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(
        timed_out.headers().get(header::STRICT_TRANSPORT_SECURITY),
        Some(&HeaderValue::from_static(
            "max-age=86400; includeSubDomains"
        ))
    );

    let stream_resp = app
        .oneshot(
            Request::builder()
                .uri("/stream-slow-body")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let mut stream_body = stream_resp.into_body();
    let frame = stream_body
        .frame()
        .await
        .ok_or("missing sse frame")??
        .into_data()
        .map_err(|_| "expected data frame")?;
    assert_eq!(frame.as_ref(), b"data: after-header-timeout\n\n");
    Ok(())
}

#[tokio::test]
async fn native_subrouters_isolate_limits_and_exempt_health_probes_from_global_concurrency()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(Clone)]
    struct AppState {
        label: &'static str,
    }

    let entered = Arc::new(Barrier::new(3));
    let release = Arc::new(Notify::new());

    let lifecycle = Lifecycle::default();
    let registry = ReadinessRegistry::new(lifecycle.signal());
    registry.register_critical("db", Duration::from_secs(1), || async {
        Ok::<(), &'static str>(())
    })?;
    let _ = registry.refresh_all().await;

    let entered_route = Arc::clone(&entered);
    let release_route = Arc::clone(&release);

    let strict_subrouter = Router::<AppState>::new()
        .route(
            "/echo",
            post(|State(st): State<AppState>, body: Bytes| async move {
                format!("{}:{}", st.label, body.len())
            }),
        )
        .with_body_limit(Some(8));

    let app = Router::<AppState>::new()
        .nest("/strict", strict_subrouter)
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
        .with_state(AppState { label: "st" })
        .with_health_routes("demo-api", "0.9.0", &registry)
        .with_http_policy({
            let mut hp = HttpPolicyConfig::default();
            hp.max_in_flight = Some(2);
            if let Some(ctx) = hp.request_context.as_mut() {
                ctx.http_trace = false;
            }
            hp
        });

    let strict_413 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/strict/echo")
                .body(Body::from("123456789"))?,
        )
        .await?;
    assert_eq!(strict_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let h1 = tokio::spawn({
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri("/work").body(Body::empty()).ok()?)
                .await
                .ok()
        }
    });
    let h2 = tokio::spawn({
        let app = app.clone();
        async move {
            app.oneshot(Request::builder().uri("/work").body(Body::empty()).ok()?)
                .await
                .ok()
        }
    });

    entered.wait().await;

    let shed = app
        .clone()
        .oneshot(Request::builder().uri("/fast").body(Body::empty())?)
        .await?;
    assert_eq!(shed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        shed.headers().get(header::RETRY_AFTER),
        Some(&HeaderValue::from_static("1"))
    );

    // Health probes remain exempt while concurrency is saturated.
    let live = app
        .clone()
        .oneshot(Request::builder().uri("/health/live").body(Body::empty())?)
        .await?;
    assert_eq!(live.status(), StatusCode::OK);

    let ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ready.status(), StatusCode::OK);

    release.notify_waiters();
    let _ = h1.await?;
    let _ = h2.await?;

    let recovered = app
        .oneshot(Request::builder().uri("/fast").body(Body::empty())?)
        .await?;
    assert_eq!(recovered.status(), StatusCode::OK);
    let _ = ConcurrencyBudget::new(1);
    Ok(())
}

#[tokio::test]
async fn json_query_and_path_extractors_never_leak_internal_rust_names_or_input_snippets()
-> Result<(), Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum SecretInternalRole {
        SuperAdminInternalVariant,
    }

    #[derive(Deserialize)]
    struct SecretPayload {
        _internal_role_field: SecretInternalRole,
    }

    #[derive(Deserialize)]
    struct SecretQuery {
        _secret_numeric_limit: u32,
    }

    let app = Router::new()
        .route(
            "/json",
            post(|Json(_p): Json<SecretPayload>| async { "ok" }),
        )
        .route(
            "/query",
            get(|Query(_q): Query<SecretQuery>| async { "ok" }),
        )
        .route("/path/{id}", get(|Path(_id): Path<u64>| async { "ok" }))
        .with_http_policy({
            let mut hp = HttpPolicyConfig::default();
            if let Some(ctx) = hp.request_context.as_mut() {
                ctx.http_trace = false;
            }
            hp
        });

    let bad_json = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/json")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"_internal_role_field":"client_secret_probe_999"}"#,
                ))?,
        )
        .await?;
    assert_eq!(bad_json.status(), StatusCode::BAD_REQUEST);
    let json_text = String::from_utf8(to_bytes(bad_json.into_body(), 4096).await?.to_vec())?;
    assert!(!json_text.contains("SuperAdminInternalVariant"));
    assert!(!json_text.contains("super_admin_internal_variant"));
    assert!(!json_text.contains("client_secret_probe_999"));
    assert!(!json_text.contains("_internal_role_field"));

    let bad_query = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/query?_secret_numeric_limit=probe_token_xyz")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bad_query.status(), StatusCode::BAD_REQUEST);
    let query_text = String::from_utf8(to_bytes(bad_query.into_body(), 4096).await?.to_vec())?;
    assert!(!query_text.contains("_secret_numeric_limit"));
    assert!(!query_text.contains("probe_token_xyz"));

    let bad_path = app
        .oneshot(
            Request::builder()
                .uri("/path/not_a_number_probe")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(bad_path.status(), StatusCode::BAD_REQUEST);
    let path_text = String::from_utf8(to_bytes(bad_path.into_body(), 4096).await?.to_vec())?;
    assert!(!path_text.contains("not_a_number_probe"));
    Ok(())
}

#[tokio::test]
async fn http_policy_origin_and_csrf_guards_run_inside_request_context_with_correlation_id()
-> Result<(), Box<dyn std::error::Error>> {
    use svrkit_web::layer::{
        CsrfOriginGuardPolicy, HttpMetricsCollector, OriginGuardPolicy, RequestContextHook,
    };
    use svrkit_web::protocol::csrf::CsrfPolicy;
    use svrkit_web::protocol::origin::OriginTlsPolicy;

    let metrics = Arc::new(HttpMetricsCollector::new());
    let mut origin_hp = HttpPolicyConfig::default();
    origin_hp.origin_guard = Some(OriginGuardPolicy::new(
        &["https://app.example.com"],
        OriginTlsPolicy::RequireHttps,
    )?);
    if let Some(ctx) = origin_hp.request_context.as_mut() {
        ctx.http_trace = false;
        ctx.hook = Some(Arc::clone(&metrics) as Arc<dyn RequestContextHook>);
    }

    let origin_app = Router::new()
        .route("/mutate", post(|| async { "ok" }))
        .with_http_policy(origin_hp);

    let origin_403 = origin_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://evil.example.com")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(origin_403.status(), StatusCode::FORBIDDEN);
    assert!(is_problem_json(&origin_403));
    let header_corr = origin_403
        .headers()
        .get("x-correlation-id")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing x-correlation-id header")?
        .to_owned();
    assert!(!header_corr.is_empty());
    let origin_json = body_json(origin_403).await?;
    assert_eq!(
        origin_json.get("correlationId").and_then(|v| v.as_str()),
        Some(header_corr.as_str())
    );
    assert_eq!(metrics.snapshot().requests_total, 1);

    let csrf_policy = CsrfPolicy::hmac_sha256("router:csrf:v1", vec![0x77_u8; 32])?;
    let mut csrf_hp = HttpPolicyConfig::default();
    csrf_hp.csrf_guard = Some(CsrfOriginGuardPolicy::new(
        &["https://app.example.com"],
        OriginTlsPolicy::RequireHttps,
        "__Host-sid",
        csrf_policy,
    )?);
    if let Some(ctx) = csrf_hp.request_context.as_mut() {
        ctx.http_trace = false;
    }

    let csrf_app = Router::new()
        .route("/mutate", post(|| async { "ok" }))
        .with_http_policy(csrf_hp);

    let csrf_403 = csrf_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/mutate")
                .header(header::ORIGIN, "https://app.example.com")
                .header(header::COOKIE, "__Host-sid=sess-42")
                .header("x-csrf-token", "invalid-token")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(csrf_403.status(), StatusCode::FORBIDDEN);
    assert!(is_problem_json(&csrf_403));
    let csrf_corr = csrf_403
        .headers()
        .get("x-correlation-id")
        .and_then(|v| v.to_str().ok())
        .ok_or("missing x-correlation-id header")?
        .to_owned();
    assert!(!csrf_corr.is_empty());
    let csrf_json = body_json(csrf_403).await?;
    assert_eq!(
        csrf_json.get("correlationId").and_then(|v| v.as_str()),
        Some(csrf_corr.as_str())
    );
    assert_eq!(
        csrf_json.get("code").and_then(|v| v.as_str()),
        Some("CSRF_INVALID")
    );
    Ok(())
}

#[tokio::test]
async fn with_request_context_preserves_custom_route_extractor()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Mutex;
    use svrkit_web::layer::{RequestCompletion, RequestContextConfig, RequestContextHook};

    #[derive(Default)]
    struct CaptureRoute(Mutex<Vec<String>>);
    impl RequestContextHook for CaptureRoute {
        fn on_finish(&self, completion: &RequestCompletion<'_>) {
            if let Ok(mut guard) = self.0.lock() {
                guard.push(completion.route.to_owned());
            }
        }
    }

    let hook = Arc::new(CaptureRoute::default());
    let mut cfg = RequestContextConfig::new();
    cfg.http_trace = false;
    cfg.hook = Some(Arc::clone(&hook) as Arc<dyn RequestContextHook>);
    cfg.route_extractor = Some(Arc::new(|parts| {
        Some(format!("custom:{}", parts.uri.path()))
    }));

    let app = Router::new()
        .route("/items/{id}", get(|| async { "ok" }))
        .with_request_context(cfg);

    let resp = app
        .oneshot(Request::builder().uri("/items/99").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);

    let routes = hook.0.lock().map_err(|_| "lock poisoned")?.clone();
    assert_eq!(routes, vec!["custom:/items/99".to_owned()]);
    Ok(())
}

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::Request as AxumRequest;
use axum::http::{HeaderValue, Method, Request, StatusCode, header};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use tower::ServiceExt as _;

use svrkit::cancel::CancelToken;
use svrkit::clock::EpochClock;
use svrkit::config::{
    ConfigIssues, SecretString, parse_bool_env, parse_optional_u64, parse_positive_u32,
    parse_required_env, require_http_url, require_non_empty,
};
use svrkit::crypto::{
    base64_std_decode, base64_std_encode, base64url_decode, base64url_encode, constant_time_eq,
    hmac_sha256, sha256_hex,
};
use svrkit::error::{DiagnosticRedactor, ErrorChain};
use svrkit::host::{
    HostError, Lifecycle, OriginTlsPolicy, OriginValidationError, ReadinessMonitor, ServeError,
    ServerHost, TaskSupervisionError, TaskSupervisor, serve_with_graceful_shutdown,
    validate_allowed_origins,
};
use svrkit::http::admission::{
    BoundedJsonWriter, ConcurrencyBudget, ResponseSlot, json_bytes_response, read_bounded_body,
};
use svrkit::http::cors::CorsPolicy;
use svrkit::http::headers::{
    PROBLEM_JSON_CONTENT_TYPE, bearer_token_strict, cookie_value, extract_optional_bearer_str,
    parse_basic_auth_str, valid_ascii_header_token,
};
use svrkit::http::observation::{generate_correlation_id, route_template, target_uri};
use svrkit::http::stack::HttpStack;
use svrkit::idempotency::{
    IdempotencyOutcome, StoredIdempotencyError, compute_payload_sha256, evaluate_stored_idempotency,
};
use svrkit::s3_presign::{
    PresignPutParams, format_amz_timestamps, presign_put_url, validate_safe_path_segment,
};

#[tokio::test]
async fn graceful_shutdown_times_out_when_connection_stays_open() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let lifecycle = Arc::new(Lifecycle::default());
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

    let entered = Arc::new(tokio::sync::Mutex::new(Some(entered_tx)));
    let release = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));

    let app = Router::new().route(
        "/hang",
        get(move || {
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            async move {
                if let Some(tx) = entered.lock().await.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release.lock().await.take() {
                    let _ = rx.await;
                }
                "unblocked"
            }
        }),
    );

    let server = tokio::spawn(serve_with_graceful_shutdown(
        listener,
        app,
        Arc::clone(&lifecycle),
        async move {
            let _ = stop_rx.await;
        },
        Duration::from_millis(60),
    ));

    // Open a raw TCP connection and send an HTTP/1.1 GET /hang request so the handler stays active.
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req_bytes = b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut written = 0;
    while written < req_bytes.len() {
        stream.writable().await.unwrap();
        match stream.try_write(&req_bytes[written..]) {
            Ok(n) => written += n,
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("failed to write HTTP request: {err}"),
        }
    }

    entered_rx.await.unwrap();
    let _ = stop_tx.send(());

    let result = server.await.unwrap();
    assert!(matches!(result, Err(ServeError::DrainTimeout { .. })));
    assert!(lifecycle.signal().is_shutting_down());

    let _ = release_tx.send(());
    drop(stream);
}

#[tokio::test]
async fn server_host_triggers_shutdown_when_supervised_task_fails_early() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let host = ServerHost::new(addr).with_drain_timeout(Duration::from_secs(2));
    let err = host
        .serve_listener_with_shutdown(listener, std::future::pending::<()>(), |_ctx| async move {
            let mut supervisor = TaskSupervisor::<String>::new();
            supervisor.spawn(async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Err("fatal background failure".to_owned())
            });
            let app = Router::new().route("/ping", get(|| async { "pong" }));
            Ok((app, supervisor))
        })
        .await
        .unwrap_err();

    assert!(matches!(
        err,
        HostError::Task(TaskSupervisionError::Task(ref msg)) if msg == "fatal background failure"
    ));
}

#[tokio::test]
async fn http_stack_observation_and_admission_compose_end_to_end() {
    let clock = EpochClock::fixed_millis(1_760_000_000_123);
    let budget = ConcurrencyBudget::new(2);
    let allowed = vec!["https://web.example.com".to_owned()];
    validate_allowed_origins(&allowed, OriginTlsPolicy::RequireHttps).unwrap();
    let cors = CorsPolicy::rest(&allowed, "x-csrf-token", &[])
        .build()
        .unwrap();

    let router = Router::new().route(
        "/v1/items/{id}",
        post({
            let clock = clock.clone();
            let budget = budget.clone();
            move |req: AxumRequest| {
                let clock = clock.clone();
                let budget = budget.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let route = route_template(&parts).to_owned();
                    let target = target_uri(&parts).to_owned();
                    let token = extract_optional_bearer_str(&parts.headers)
                        .unwrap()
                        .unwrap_or("anon")
                        .to_owned();
                    let raw = read_bounded_body(
                        body,
                        256,
                        tokio::time::Instant::now() + Duration::from_secs(2),
                    )
                    .await
                    .unwrap();
                    let slot = ResponseSlot::try_admit(&budget).unwrap();
                    let cancel = CancelToken::new();
                    let corr = generate_correlation_id(clock.now_millis());
                    let payload = serde_json::json!({
                        "route": route,
                        "target": target,
                        "token": token,
                        "len": raw.len(),
                        "correlationId": corr,
                    });
                    let bytes = BoundedJsonWriter::encode_value(&payload, 1024, &cancel).unwrap();
                    json_bytes_response(slot.retain_vec(bytes))
                }
            }
        }),
    );

    let app = HttpStack::default()
        .with_cors(Some(cors))
        .with_max_body_bytes(Some(1024))
        .apply(router);

    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/items/99?mode=fast")
                .header(header::ORIGIN, "https://web.example.com")
                .header(header::AUTHORIZATION, "Bearer sps1_test.token")
                .body(Body::from("hello"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );

    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["route"], "/v1/items/{id}");
    assert_eq!(json["target"], "/v1/items/99?mode=fast");
    assert_eq!(json["token"], "sps1_test.token");
    assert_eq!(json["len"], 5);
    assert_eq!(json["correlationId"].as_str().unwrap().len(), 36);
}

#[test]
fn config_crypto_headers_error_idempotency_and_s3_contracts() {
    // Config aggregation & secret redaction
    let secret = SecretString::from_str_value("sk-live-9999");
    assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
    assert_eq!(secret.expose_secret(), "sk-live-9999");

    let mut issues = ConfigIssues::new();
    let _ = issues.record(
        "API_KEY",
        parse_required_env("API_KEY", Err(std::env::VarError::NotPresent)),
    );
    let _ = issues.record(
        "TIMEOUT_SECS",
        parse_optional_u64("TIMEOUT_SECS", 10, Ok("not-int".into())),
    );
    let _ = issues.record(
        "MAX_CONNS",
        parse_positive_u32("MAX_CONNS", 8, Ok("0".into())),
    );
    let _ = issues.record(
        "ENABLED",
        parse_bool_env("ENABLED", true, Ok("nope".into())),
    );
    let _ = issues.record("BUCKET", require_non_empty("cfg", "bucket", ""));
    let _ = issues.record("URL", require_http_url("cfg", "url", "ws://bad"));
    let report = issues.finish::<()>(None).unwrap_err();
    assert!(report.contains("6 issue(s)"));

    // Crypto + headers
    let digest = sha256_hex(b"svrkit");
    assert!(constant_time_eq(digest.as_bytes(), digest.as_bytes()));
    let mac = hmac_sha256(b"k", b"msg");
    assert_eq!(
        base64url_decode(&base64url_encode(&mac)).as_deref(),
        Some(&mac[..])
    );
    assert_eq!(
        base64_std_decode(&base64_std_encode(&mac)).as_deref(),
        Some(&mac[..])
    );

    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_123.abc"),
    );
    assert_eq!(
        bearer_token_strict(&hdrs, &["x-internal"]).unwrap(),
        "tok_123.abc"
    );
    assert_eq!(PROBLEM_JSON_CONTENT_TYPE, "application/problem+json");
    assert_eq!(valid_ascii_header_token(" idem-1 ", 64), Some("idem-1"));
    assert_eq!(cookie_value(&hdrs, "sid").unwrap(), None);
    let basic = format!("Basic {}", base64_std_encode(b"client:secret"));
    assert_eq!(
        parse_basic_auth_str(&basic, false).unwrap(),
        ("client".into(), "secret".into())
    );

    // Error redaction
    #[derive(Debug, thiserror::Error)]
    #[error("raw-credential=abc")]
    struct SecretErr;
    fn redact(e: &(dyn std::error::Error + 'static)) -> Option<String> {
        e.downcast_ref::<SecretErr>()
            .map(|_| "SAFE_SUMMARY".to_owned())
    }
    let e = SecretErr;
    assert_eq!(
        ErrorChain::new(&e, Some(DiagnosticRedactor::new(redact))).to_string(),
        "SAFE_SUMMARY"
    );

    // Idempotency
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        amount: u64,
    }
    let h = compute_payload_sha256(&Payload { amount: 100 }).unwrap();
    let replayed: IdempotencyOutcome<Payload> =
        evaluate_stored_idempotency("POST /pay", &h, "POST /pay", &h, 200, r#"{"amount":100}"#)
            .unwrap();
    assert_eq!(
        replayed,
        IdempotencyOutcome::Replay {
            status_code: 200,
            response: Payload { amount: 100 },
        }
    );
    assert_eq!(
        evaluate_stored_idempotency::<Payload>(
            "POST /pay",
            &h,
            "POST /pay",
            "other-hash",
            200,
            r#"{"amount":100}"#,
        ),
        Err(StoredIdempotencyError::Mismatch)
    );

    // Origin validation
    assert_eq!(
        validate_allowed_origins(
            &["http://prod.example.com".into()],
            OriginTlsPolicy::RequireHttps
        ),
        Err(OriginValidationError::InsecureProductionOrigin {
            origin: "http://prod.example.com".into(),
        })
    );

    // S3 presign deterministic vector
    validate_safe_path_segment("object_id", "vid_2026-01").unwrap();
    let now: SystemTime = UNIX_EPOCH + Duration::from_secs(1_709_251_199);
    assert_eq!(
        format_amz_timestamps(now).unwrap(),
        ("20240229".into(), "20240229T235959Z".into())
    );
    let signed = presign_put_url(&PresignPutParams {
        endpoint_base_url: "https://s3.us-east-1.amazonaws.com",
        bucket: "demo-bucket",
        object_key: "uploads/vid_2026-01.mp4",
        region: "us-east-1",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        content_type: "video/mp4",
        expires_in_secs: 300,
        now,
    })
    .unwrap();
    assert!(
        signed
            .starts_with("https://s3.us-east-1.amazonaws.com/demo-bucket/uploads/vid_2026-01.mp4?")
    );
    assert!(signed.contains("X-Amz-Signature="));

    // Readiness default check
    let lc = Lifecycle::default();
    let mon = ReadinessMonitor::new(lc.signal());
    assert!(!mon.handle().is_ready());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn test_support_helpers_work_from_external_integration_test() {
    let ctx = svrkit::testing::TestHost::context();
    assert!(!ctx.shutdown.is_shutting_down());

    let app = HttpStack::default().apply(Router::new().route("/ok", get(|| async { "ok" })));
    let (status, _headers, body) = svrkit::testing::send_request(
        app,
        Request::builder().uri("/ok").body(Body::empty()).unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"ok");
}

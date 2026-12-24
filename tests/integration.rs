use serde::{Deserialize, Serialize};

use svrkit::cancel::CancelToken;
use svrkit::clock::EpochClock;
use svrkit::config::{
    ConfigIssues, RuntimeEnv, SecretString, expand_env_template, parse_bool_env,
    parse_optional_u64, parse_positive_u32, parse_required_env, require_host_port,
    require_http_url, require_http_url_normalized, require_non_empty, validate_secret_env_template,
};
use svrkit::crypto::{
    base64_std_decode, base64_std_encode, base64url_decode, base64url_encode, constant_time_eq,
    hmac_sha256, sha256_hex,
};
use svrkit::error::{
    DiagnosticRedactor, ErrorChain, ErrorKind, ProblemInvalidParam, sanitize_server_problem_fields,
};
use svrkit::idempotency::{
    IdempotencyOutcome, StoredIdempotencyError, compute_payload_sha256, evaluate_stored_idempotency,
};

#[test]
fn zero_io_core_contracts_work_without_default_features() {
    // Cancel & clock
    let cancel = CancelToken::new();
    assert!(cancel.checkpoint().is_ok());
    cancel.cancel();
    assert!(cancel.checkpoint().is_err());

    let clock = EpochClock::fixed_millis(1_760_000_000_123);
    assert_eq!(clock.now_millis(), 1_760_000_000_123);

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
    let report = issues.finish::<()>(None).expect_err("issues recorded");
    assert!(report.contains("6 issue(s)"));

    assert_eq!(
        expand_env_template("${HOST:-127.0.0.1}:${PORT:-8080}", |k| {
            (k == "PORT").then(|| "9000".into())
        })
        .expect("template"),
        "127.0.0.1:9000"
    );
    assert_eq!(
        "production".parse::<RuntimeEnv>().expect("env"),
        RuntimeEnv::Production
    );
    assert_eq!(
        require_host_port("server.toml", "bind_addr", "0.0.0.0:8080").expect("host_port"),
        "0.0.0.0:8080"
    );
    assert_eq!(
        require_http_url_normalized("server.toml", "url", "https://api.example.com/").expect("url"),
        "https://api.example.com"
    );
    validate_secret_env_template(
        "AUTH_HMAC_SECRET=\nLLM_API_KEY=\n",
        &["AUTH_HMAC_SECRET", "LLM_API_KEY"],
    )
    .expect("secret-only .env.example");

    // Crypto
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

    // Error redaction & ErrorKind / RFC 9457 sanitization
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
    assert_eq!(ErrorKind::Validation.status_code(), 422);
    assert!(ErrorKind::Internal.is_server_error());
    let (detail, hint, params) = sanitize_server_problem_fields(
        500,
        Some("raw db err".into()),
        Some("secret hint".into()),
        vec![ProblemInvalidParam {
            name: "f".into(),
            reason: "r".into(),
        }],
        Some("internal error"),
    );
    assert_eq!(detail.as_deref(), Some("internal error"));
    assert_eq!(hint, None);
    assert!(params.is_empty());

    // Idempotency
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        amount: u64,
    }
    let h = compute_payload_sha256(&Payload { amount: 100 }).expect("hash");
    let replayed: IdempotencyOutcome<Payload> =
        evaluate_stored_idempotency("POST /pay", &h, "POST /pay", &h, 200, r#"{"amount":100}"#)
            .expect("replay");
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
}

#[cfg(feature = "s3-presign")]
#[test]
fn s3_presign_contract_works_independently() {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use svrkit::s3_presign::{
        PresignPutParams, format_amz_timestamps, presign_put_url, validate_safe_path_segment,
    };

    validate_safe_path_segment("object_id", "vid_2026-01").expect("valid segment");
    let now: SystemTime = UNIX_EPOCH + Duration::from_secs(1_709_251_199);
    assert_eq!(
        format_amz_timestamps(now).expect("timestamps"),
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
    .expect("presign");
    assert!(
        signed
            .starts_with("https://s3.us-east-1.amazonaws.com/demo-bucket/uploads/vid_2026-01.mp4?")
    );
    assert!(signed.contains("X-Amz-Signature="));
}

#[cfg(feature = "ai-client")]
#[test]
fn ai_client_public_helpers_and_construction_work_without_http_feature() {
    use svrkit::ai_client::{
        AiClient, extract_first_choice_text, resolve_chat_completions_url, strip_json_fence,
    };

    assert_eq!(
        resolve_chat_completions_url("https://api.example.com/v1").expect("url"),
        "https://api.example.com/v1/chat/completions"
    );
    assert_eq!(strip_json_fence("```json\n{}\n```"), "{}");
    let text =
        extract_first_choice_text(r#"{"choices":[{"message":{"content":"ok"}}]}"#).expect("choice");
    assert_eq!(text, "ok");

    let client = AiClient::new(
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-integration-secret"),
    )
    .expect("client constructs without global crypto provider");
    assert!(!format!("{client:?}").contains("sk-integration-secret"));
}

#[cfg(feature = "host")]
#[tokio::test]
async fn graceful_shutdown_times_out_when_connection_stays_open() {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;

    use svrkit::host::{Lifecycle, ServeError, serve_with_graceful_shutdown};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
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

    let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let req_bytes = b"GET /hang HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let mut written = 0;
    while written < req_bytes.len() {
        stream.writable().await.expect("writable");
        match stream.try_write(&req_bytes[written..]) {
            Ok(n) => written += n,
            Err(ref err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(err) => panic!("failed to write HTTP request: {err}"),
        }
    }

    entered_rx.await.expect("entered");
    let _ = stop_tx.send(());

    let result = server.await.expect("join");
    assert!(matches!(result, Err(ServeError::DrainTimeout { .. })));
    assert!(lifecycle.signal().is_shutting_down());

    let _ = release_tx.send(());
    drop(stream);
}

#[cfg(feature = "host")]
#[tokio::test]
async fn server_host_triggers_shutdown_when_supervised_task_fails_early() {
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;

    use svrkit::host::{HostError, ServerHost, TaskSupervisionError, TaskSupervisor};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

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
        .expect_err("task failed");

    assert!(matches!(
        err,
        HostError::Task(TaskSupervisionError::Task(ref msg)) if msg == "fatal background failure"
    ));
}

#[cfg(all(feature = "http", feature = "host"))]
#[tokio::test]
async fn http_stack_observation_and_admission_compose_end_to_end() {
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::extract::Request as AxumRequest;
    use axum::http::{HeaderValue, Method, Request, StatusCode, header};
    use axum::routing::post;
    use tower::ServiceExt as _;

    use svrkit::host::{
        Lifecycle, OriginTlsPolicy, OriginValidationError, ReadinessMonitor,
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

    let clock = EpochClock::fixed_millis(1_760_000_000_123);
    let budget = ConcurrencyBudget::new(2);
    let allowed = vec!["https://web.example.com".to_owned()];
    validate_allowed_origins(&allowed, OriginTlsPolicy::RequireHttps).expect("valid origins");
    let cors = CorsPolicy::rest(&allowed, "x-csrf-token", &[])
        .build()
        .expect("cors");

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
                        .expect("bearer")
                        .unwrap_or("anon")
                        .to_owned();
                    let raw = read_bounded_body(
                        body,
                        256,
                        tokio::time::Instant::now() + Duration::from_secs(2),
                    )
                    .await
                    .expect("body");
                    let slot = ResponseSlot::try_admit(&budget).expect("slot");
                    let cancel = CancelToken::new();
                    let corr = generate_correlation_id(clock.now_millis());
                    let payload = serde_json::json!({
                        "route": route,
                        "target": target,
                        "token": token,
                        "len": raw.len(),
                        "correlationId": corr,
                    });
                    let bytes =
                        BoundedJsonWriter::encode_value(&payload, 1024, &cancel).expect("encode");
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
                .expect("request"),
        )
        .await
        .expect("oneshot");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some(&HeaderValue::from_static("https://web.example.com"))
    );

    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .expect("body");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["route"], "/v1/items/{id}");
    assert_eq!(json["target"], "/v1/items/99?mode=fast");
    assert_eq!(json["token"], "sps1_test.token");
    assert_eq!(json["len"], 5);
    assert_eq!(json["correlationId"].as_str().expect("str").len(), 36);

    // Headers + origin + readiness contracts
    let mut hdrs = axum::http::HeaderMap::new();
    hdrs.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer tok_123.abc"),
    );
    assert_eq!(
        bearer_token_strict(&hdrs, &["x-internal"]).expect("bearer"),
        "tok_123.abc"
    );
    assert_eq!(PROBLEM_JSON_CONTENT_TYPE, "application/problem+json");
    assert_eq!(valid_ascii_header_token(" idem-1 ", 64), Some("idem-1"));
    assert_eq!(cookie_value(&hdrs, "sid").expect("cookie"), None);
    let basic = format!("Basic {}", base64_std_encode(b"client:secret"));
    assert_eq!(
        parse_basic_auth_str(&basic, false).expect("basic"),
        ("client".into(), "secret".into())
    );
    assert_eq!(
        validate_allowed_origins(
            &["http://prod.example.com".into()],
            OriginTlsPolicy::RequireHttps
        ),
        Err(OriginValidationError::InsecureProductionOrigin {
            origin: "http://prod.example.com".into(),
        })
    );
    let lc = Lifecycle::default();
    let mon = ReadinessMonitor::new(lc.signal());
    assert!(!mon.handle().is_ready());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn test_support_helpers_and_app_builder_work_from_external_integration_test() {
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;

    use svrkit::http::module::AppBuilder;
    use svrkit::http::observation::ObservationConfig;
    use svrkit::http::stack::HttpStack;
    use svrkit::testing::TestHost;

    let ctx = TestHost::context();
    assert!(!ctx.shutdown.is_shutting_down());

    let app = HttpStack::default().apply(Router::new().route("/ok", get(|| async { "ok" })));
    let (status, _headers, body) = svrkit::testing::send_request(
        app,
        Request::builder()
            .uri("/ok")
            .body(Body::empty())
            .expect("req"),
    )
    .await
    .expect("send_request");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(&body[..], b"ok");

    let built = AppBuilder::new()
        .with_liveness_route("/livez")
        .with_readiness_route("/readyz", ctx.readiness.clone())
        .with_openapi_31_route("/openapi.json", || {
            serde_json::json!({
                "openapi": "3.1.0",
                "info": { "title": "Svrkit Demo", "version": "0.2.0" },
                "paths": { "/livez": {} }
            })
        })
        .with_stack(HttpStack::default().with_trace(false))
        .with_observation(ObservationConfig::new())
        .build();

    let host = TestHost::with_clock(built, 1_760_000_000_000);
    host.advance_clock(Duration::from_millis(500));
    assert_eq!(host.clock().now_millis(), 1_760_000_000_500);

    let r1 = host
        .get("/readyz")
        .correlation_id("corr-int-1")
        .send()
        .await;
    assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(r1.correlation_id(), Some("corr-int-1"));

    ctx.readiness
        .refresh_once(|| async { Ok::<(), &'static str>(()) })
        .await
        .expect("probe ok");

    let r2 = host.get("/readyz").send().await;
    assert_eq!(r2.status(), StatusCode::OK);
    assert!(r2.correlation_id().is_some());
}

#[cfg(feature = "toml")]
#[test]
fn config_first_toml_loader_and_secret_only_dotenv_compose_end_to_end() {
    use std::collections::HashMap;

    use svrkit::{
        RuntimeEnv, SecretString, TomlConfigLoader, deserialize_optional_secret,
        validate_dotenv_allowlist, validate_secret_env_template,
    };

    const EMBEDDED_TOML: &str = r#"
[runtime]
env = "${APP_ENV:-development}"
log_filter = "${RUST_LOG:-info,server=debug}"

[http]
bind_addr = "${BIND_ADDR:-127.0.0.1:8080}"

[secrets]
auth_hmac = "${AUTH_HMAC_SECRET:?AUTH_HMAC_SECRET is required}"
llm_api_key = "${LLM_API_KEY}"
"#;

    const ENV_EXAMPLE: &str = "\
# Private credentials ONLY
AUTH_HMAC_SECRET=
LLM_API_KEY=
";

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AppConfig {
        runtime: RuntimeCfg,
        http: HttpCfg,
        secrets: SecretsCfg,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RuntimeCfg {
        env: RuntimeEnv,
        log_filter: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct HttpCfg {
        bind_addr: String,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SecretsCfg {
        auth_hmac: SecretString,
        #[serde(default, deserialize_with = "deserialize_optional_secret")]
        llm_api_key: Option<SecretString>,
    }

    let allowed = ["AUTH_HMAC_SECRET", "LLM_API_KEY"];
    validate_secret_env_template(ENV_EXAMPLE, &allowed).expect("valid .env.example");
    validate_dotenv_allowlist("AUTH_HMAC_SECRET=live\"key\nLLM_API_KEY=\n", &allowed)
        .expect("valid .env");

    let loader = TomlConfigLoader::new("config/server.toml", EMBEDDED_TOML)
        .with_default_path("config/server.toml")
        .with_env_override_var("APP_CONFIG");

    let cfg: AppConfig = loader
        .load_with_map(&HashMap::from([
            ("APP_ENV", "production"),
            ("AUTH_HMAC_SECRET", "hmac\"quote\\slash\n${RAW}"),
        ]))
        .expect("load config");

    assert!(cfg.runtime.env.is_production());
    assert_eq!(cfg.runtime.log_filter, "info,server=debug");
    assert_eq!(cfg.http.bind_addr, "127.0.0.1:8080");
    assert_eq!(
        cfg.secrets.auth_hmac.expose_secret(),
        "hmac\"quote\\slash\n${RAW}"
    );
    assert!(cfg.secrets.llm_api_key.is_none());
    assert!(!format!("{cfg:?}").contains("quote"));
}

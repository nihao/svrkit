#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
use serde::{Deserialize, Serialize};

use svrkit::config::{
    ConfigIssues, RuntimeEnv, SecretString, expand_env_template, parse_bool_env,
    parse_optional_u64, parse_positive_u32, parse_required_env, require_host_port,
    require_http_url, require_http_url_normalized, require_non_empty, validate_secret_env_template,
};
use svrkit::core::crypto::{
    base64_std_decode, base64_std_encode, base64url_decode, base64url_encode, constant_time_eq,
    hmac_sha256, sha256_hex,
};
use svrkit::core::error::{
    ApplicationError, DataIntegrityError, DiagnosticRedactor, ErrorExposure, ErrorKind,
    SafeDiagnostic,
};
use svrkit::core::idempotency::{
    DigestBindingOutcome, IdempotencyKey, IdempotencyOutcome, IdempotencyScope,
    StoredIdempotencyRecord, compute_payload_sha256, compute_payload_sha256_bytes,
    evaluate_digest_binding, evaluate_idempotency_replay,
};
use svrkit::core::retry::{
    CommitPhase, RetryClass, classify_application_error_in_phase, contains_corrupt_fact,
};
use svrkit::runtime::cancel::CancellationToken;
use svrkit::runtime::clock::EpochClock;

#[test]
fn zero_io_core_contracts_work_without_default_features() {
    // Base prelude (4 zero-Tokio items)
    {
        use svrkit::prelude::{ApplicationError, CancellationToken, IdempotencyKey, RuntimeEnv};

        let cancel = CancellationToken::new();
        assert!(cancel.checkpoint().is_ok());
        cancel.cancel();
        assert!(cancel.checkpoint().is_err());

        let key = IdempotencyKey::parse_printable_128("idem-base-1").expect("key");
        assert_eq!(key.as_str(), "idem-base-1");
        assert_eq!(
            "production".parse::<RuntimeEnv>().expect("env"),
            RuntimeEnv::Production
        );
        let err = ApplicationError::bad_request("INVALID_INPUT", "Invalid input");
        assert_eq!(err.kind(), ErrorKind::BadRequest);
    }

    // Cancel & clock
    let cancel = CancellationToken::new();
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

    // Fail-closed SafeDiagnostic redaction, protocol-agnostic ErrorKind/ErrorExposure, and retry
    #[derive(Debug, thiserror::Error)]
    #[error("raw-credential=abc")]
    struct SecretErr;
    fn redact(e: &(dyn std::error::Error + 'static)) -> Option<String> {
        e.downcast_ref::<SecretErr>()
            .map(|_| "SAFE_SUMMARY".to_owned())
    }
    let secret_err = SecretErr;
    assert_eq!(
        SafeDiagnostic::new(&secret_err, Some(DiagnosticRedactor::new(redact))).to_string(),
        "SAFE_SUMMARY"
    );
    let fallback_diag = SafeDiagnostic::new(&secret_err, None).to_string();
    assert!(!fallback_diag.contains("raw-credential=abc"));

    assert!(!ErrorKind::Validation.is_internal());
    assert!(ErrorKind::Internal.is_internal());
    assert_eq!(ErrorKind::Validation.default_code(), "VALIDATION_ERROR");

    let public_err = ApplicationError::validation("INVALID_AMOUNT", "Amount must be positive");
    assert_eq!(public_err.exposure(), ErrorExposure::Public);

    let internal_err =
        ApplicationError::internal("SQL_FAIL", "db host=10.0.0.5").with_detail("raw secret sql");
    assert_eq!(internal_err.exposure(), ErrorExposure::RedactedInternal);

    let not_ready = ApplicationError::service_not_ready("Service not ready");
    assert_eq!(not_ready.exposure(), ErrorExposure::ServiceNotReady);
    assert_eq!(
        classify_application_error_in_phase(&not_ready, CommitPhase::BeforeCommit),
        RetryClass::Transient
    );

    let gw_timeout = ApplicationError::new(
        ErrorKind::GatewayTimeout,
        "UPSTREAM_TIMEOUT",
        "Upstream timed out",
    );
    assert_eq!(
        classify_application_error_in_phase(&gw_timeout, CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        classify_application_error_in_phase(&gw_timeout, CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );

    let corrupt = ApplicationError::bad_request("IGNORED", "Ignored")
        .with_source(DataIntegrityError::new("orders", "payload", "corrupt json"));
    assert_eq!(corrupt.exposure(), ErrorExposure::CorruptFact);
    assert!(corrupt.is_corrupt_fact());
    assert!(contains_corrupt_fact(&corrupt));
    assert_eq!(
        classify_application_error_in_phase(&corrupt, CommitPhase::BeforeCommit),
        RetryClass::Permanent
    );

    // Pure idempotency replay, mismatch, digest binding, and corrupt receipt detection
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Payload {
        amount: u64,
    }
    let scope = IdempotencyScope::new("tenant", "acct-1").expect("scope");
    assert_eq!(scope.scope_kind(), "tenant");
    assert_eq!(scope.scope_key(), "acct-1");
    assert!(IdempotencyScope::GLOBAL.is_global());

    let key = IdempotencyKey::parse_safe_160("pay_2026:01").expect("safe key");
    assert_eq!(key.as_str(), "pay_2026:01");

    let h = compute_payload_sha256(&Payload { amount: 100 }).expect("hash");
    let record = StoredIdempotencyRecord {
        operation: "POST /pay",
        request_digest: &h,
        payload_json: r#"{"amount":100}"#,
    };
    let fresh: IdempotencyOutcome<Payload> =
        evaluate_idempotency_replay("POST /pay", &h, None).expect("new");
    assert_eq!(fresh, IdempotencyOutcome::New);

    let replayed: IdempotencyOutcome<Payload> =
        evaluate_idempotency_replay("POST /pay", &h, Some(record)).expect("replay");
    assert_eq!(
        replayed,
        IdempotencyOutcome::Replay(Payload { amount: 100 })
    );

    let mismatched: IdempotencyOutcome<Payload> =
        evaluate_idempotency_replay("POST /pay", "other-hash", Some(record)).expect("mismatch");
    assert_eq!(mismatched, IdempotencyOutcome::Mismatch);

    let corrupt_record = StoredIdempotencyRecord {
        operation: "POST /pay",
        request_digest: &h,
        payload_json: "{broken-json",
    };
    let corrupt_err = evaluate_idempotency_replay::<Payload>("POST /pay", &h, Some(corrupt_record))
        .expect_err("corrupt stored receipt must return DataIntegrityError");
    assert_eq!(corrupt_err.entity, "idempotency_receipts");

    let raw_digest = compute_payload_sha256_bytes(&Payload { amount: 100 }).expect("bytes hash");
    assert_eq!(
        evaluate_digest_binding("POST /pay", &raw_digest, "POST /pay", &raw_digest)
            .expect("matched binding"),
        DigestBindingOutcome::Matched
    );
    assert_eq!(
        evaluate_digest_binding("POST /pay", &raw_digest, "POST /pay", &[0_u8; 32])
            .expect("mismatched binding"),
        DigestBindingOutcome::Mismatch
    );
}

#[cfg(feature = "http")]
#[test]
fn standalone_http_projects_errors_idempotency_and_origin_without_axum() {
    use svrkit::core::error::{InvalidParameter, ValidationErrors};
    use svrkit::http::{
        IdempotencyMismatchPolicy, OriginTlsPolicy, OriginValidationError, ProblemAlias,
        ProblemRenderOptions, TraceIds, format_content_disposition_attachment, format_version_etag,
        kind_status_code, render_problem, render_problem_with_options, resolve_status_code,
        status_code, validate_allowed_origins,
    };
    use svrkit::prelude::ProblemPolicy;

    assert_eq!(kind_status_code(ErrorKind::Validation), 422);
    assert_eq!(kind_status_code(ErrorKind::UnsupportedOperation), 405);
    assert_eq!(kind_status_code(ErrorKind::Internal), 500);

    const ALIASES: &[ProblemAlias] = &[ProblemAlias::new(
        "LEGACY_INVALID",
        "INVALID_PAYLOAD",
        "Invalid payload",
    )];
    let policy = ProblemPolicy::new("urn:acme:problem:")
        .with_legacy_error_mirror(true)
        .with_aliases(ALIASES);
    let trace = TraceIds::new("corr-http-1").with_external_request_id("req-ext-1");

    // 1. Fail-closed 5xx sanitization strips detail, hint, invalidParams, custom code/title/type.
    let mut bad_fields = ValidationErrors::new();
    bad_fields.push("f", "r");
    let internal = ApplicationError::internal("RAW_DB_ERR", "postgres://user:pass@10.0.0.5/db")
        .with_detail("raw db err")
        .with_hint("secret hint")
        .with_invalid_parameters(bad_fields.into_params());
    let doc_500 = render_problem_with_options(
        &internal,
        &trace,
        &policy,
        &ProblemRenderOptions::new()
            .with_status_override(400)
            .with_problem_type("urn:attacker:leak"),
    );
    assert_eq!(doc_500.status, 500);
    assert_eq!(doc_500.code, "INTERNAL_ERROR");
    assert_eq!(doc_500.title, "Internal Server Error");
    assert_eq!(doc_500.problem_type, "urn:acme:problem:internal_error");
    assert_eq!(doc_500.detail, None);
    assert_eq!(doc_500.hint, None);
    assert!(doc_500.invalid_params.is_empty());
    assert_eq!(doc_500.correlation_id, "corr-http-1");
    assert_eq!(doc_500.request_id.as_deref(), Some("req-ext-1"));
    assert_eq!(
        doc_500.error.as_ref().expect("mirror").code,
        "internal_error"
    );

    // 2. DataIntegrityError always projects as 500 corrupt_fact and cannot be downgraded.
    let corrupt = ApplicationError::not_found("MASKED", "Masked")
        .with_source(DataIntegrityError::new("payments", "state", "bad enum"));
    assert_eq!(status_code(&corrupt), 500);
    assert_eq!(resolve_status_code(&corrupt, Some(404)), 500);
    let doc_corrupt = render_problem(&corrupt, &trace, &policy);
    assert_eq!(doc_corrupt.status, 500);
    assert_eq!(doc_corrupt.code, "corrupt_fact");
    assert_eq!(doc_corrupt.detail, None);

    // 3. Trusted static 503 SERVICE_NOT_READY exposes code/title but strips diagnostics.
    let not_ready = ApplicationError::service_not_ready("Service not ready");
    let doc_503 = render_problem(&not_ready, &trace, &policy);
    assert_eq!(doc_503.status, 503);
    assert_eq!(doc_503.code, "SERVICE_NOT_READY");
    assert_eq!(doc_503.title, "Service not ready");
    assert_eq!(doc_503.detail, None);

    // 4. Public 4xx error preserves detail, invalidParams, and post-sanitization alias.
    let validation = ApplicationError::validation("LEGACY_INVALID", "Old title")
        .with_detail("amount must be > 0")
        .with_invalid_parameters(vec![InvalidParameter::new("amount", "must be positive")]);
    let doc_422 = render_problem(&validation, &trace, &policy);
    assert_eq!(doc_422.status, 422);
    assert_eq!(doc_422.code, "INVALID_PAYLOAD");
    assert_eq!(doc_422.title, "Invalid payload");
    assert_eq!(doc_422.detail.as_deref(), Some("amount must be > 0"));
    assert_eq!(doc_422.invalid_params.len(), 1);

    // 5. Idempotency mismatch projection (422 vs 409) without Axum.
    assert_eq!(
        IdempotencyMismatchPolicy::Rejected422
            .resolve_outcome::<u64>(IdempotencyOutcome::New)
            .expect("new"),
        None
    );
    assert_eq!(
        IdempotencyMismatchPolicy::Conflict409
            .resolve_outcome(IdempotencyOutcome::Replay(77_u64))
            .expect("replay"),
        Some(77)
    );
    let err_422 = IdempotencyMismatchPolicy::Rejected422
        .resolve_outcome::<u64>(IdempotencyOutcome::Mismatch)
        .expect_err("422 mismatch");
    assert_eq!(status_code(&err_422), 422);
    assert_eq!(err_422.code(), "IDEMPOTENCY_KEY_REUSED");

    let err_409 = IdempotencyMismatchPolicy::Conflict409
        .resolve_digest_binding(DigestBindingOutcome::Mismatch)
        .expect_err("409 mismatch");
    assert_eq!(status_code(&err_409), 409);
    assert_eq!(err_409.code(), "IDEMPOTENCY_KEY_REUSED");

    // 6. Origin TLS policy, ETag, and Content-Disposition helpers.
    validate_allowed_origins(
        &["https://web.example.com".into()],
        OriginTlsPolicy::RequireHttps,
    )
    .expect("valid https origin");
    assert_eq!(
        validate_allowed_origins(
            &["http://prod.example.com".into()],
            OriginTlsPolicy::RequireHttps,
        ),
        Err(OriginValidationError::InsecureProductionOrigin {
            origin: "http://prod.example.com".into(),
        })
    );
    assert_eq!(format_version_etag(3), "\"v3\"");
    assert!(
        format_content_disposition_attachment("report 2026.pdf", Some("pdf"))
            .starts_with("attachment; filename=")
    );
}

#[cfg(feature = "s3-presign")]
#[test]
fn object_store_s3_presign_contract_works_independently() {
    use svrkit::object_store::{
        PresignRequestUnixParams, S3AddressingStyle, Sha256Digest, SigV4Method,
        content_addressed_key_for_digest, format_amz_timestamps_unix, presign_url_unix,
        validate_safe_path_segment,
    };

    validate_safe_path_segment("object_id", "vid_2026-01").expect("valid segment");
    use svrkit_core::EpochSecs;

    let now_unix_secs = EpochSecs::from_secs(1_709_251_199);
    assert_eq!(
        format_amz_timestamps_unix(now_unix_secs).expect("timestamps"),
        ("20240229".into(), "20240229T235959Z".into())
    );

    let digest = Sha256Digest::of_bytes(b"svrkit-media");
    let ca_key = content_addressed_key_for_digest("blobs", &digest).expect("content key");
    assert!(ca_key.as_str().starts_with("blobs/"));

    let signed = presign_url_unix(&PresignRequestUnixParams {
        method: SigV4Method::Put,
        endpoint_base_url: "https://s3.us-east-1.amazonaws.com",
        bucket: "demo-bucket",
        object_key: "uploads/vid_2026-01.mp4",
        region: "us-east-1",
        access_key_id: "AKIAIOSFODNN7EXAMPLE",
        secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token: None,
        addressing_style: S3AddressingStyle::PathStyle,
        content_type: Some("video/mp4"),
        extra_headers: &[],
        extra_query_params: &[],
        expires_in_secs: 300,
        now_unix_secs,
    })
    .expect("presign");

    assert!(
        signed
            .expose_url()
            .starts_with("https://s3.us-east-1.amazonaws.com/demo-bucket/uploads/vid_2026-01.mp4?")
    );
    assert!(signed.expose_url().contains("X-Amz-Signature="));
    assert!(signed.redacted_url().ends_with("?[REDACTED]"));
    assert!(!format!("{signed:?}").contains("X-Amz-Signature="));
}

#[cfg(feature = "http-client")]
#[test]
fn http_client_transport_construction_and_status_retry_work_independently_of_llm() {
    use std::time::Duration;

    use svrkit::http_client::{
        HttpBaseUrl, JsonTransport, RequestOptions, TransportConfig, classify_http_status,
        is_transient_http_status,
    };

    assert_eq!(classify_http_status(503), RetryClass::Transient);
    assert_eq!(classify_http_status(429), RetryClass::Transient);
    assert_eq!(classify_http_status(400), RetryClass::Permanent);
    assert!(is_transient_http_status(502));
    assert!(!is_transient_http_status(404));

    let url = HttpBaseUrl::parse("https://api.example.com/v1/health").expect("base url");
    assert_eq!(url.as_str(), "https://api.example.com/v1/health");

    let transport = JsonTransport::new(
        TransportConfig::default()
            .with_first_byte_timeout(Duration::from_secs(5))
            .with_no_proxy(true),
    )
    .expect("reqwest transport constructs without global crypto provider");
    let opts = RequestOptions::new()
        .with_bearer_token(SecretString::from_str_value("sk-http-client-secret"))
        .with_query_param("page", "1");
    assert!(!format!("{transport:?} {opts:?}").contains("sk-http-client-secret"));
}

#[cfg(feature = "http-client-router")]
#[tokio::test]
async fn http_client_from_router_drives_real_axum_router_in_process() {
    use axum::Json;
    use axum::routing::get;
    use serde_json::{Value, json};
    use svrkit::http_client::{HttpBaseUrl, JsonTransport, RequestOptions, TransportConfig};

    let router = axum::Router::new().route(
        "/v1/health",
        get(|| async { Json(json!({ "status": "ok" })) }),
    );
    let transport = JsonTransport::from_router(TransportConfig::default(), router);
    let url = HttpBaseUrl::parse("https://api.example.com/v1/health").expect("base url");
    let body: Value = transport
        .get(&url, &RequestOptions::new())
        .await
        .expect("get");
    assert_eq!(body["status"], "ok");
}

#[cfg(feature = "llm")]
#[test]
fn llm_helpers_codecs_and_client_redaction_work_separately_from_axum() {
    use svrkit::llm::{
        LlmClient, LlmProvider, parse_gemini_generate_content_response, parse_openai_chat_response,
        resolve_gemini_generate_content_url, resolve_openai_chat_completions_url, strip_json_fence,
    };

    assert_eq!(
        resolve_openai_chat_completions_url("https://api.example.com/v1")
            .expect("url")
            .as_str(),
        "https://api.example.com/v1/chat/completions"
    );
    assert_eq!(
        resolve_gemini_generate_content_url(
            "https://generativelanguage.googleapis.com",
            "gemini-2.0-flash"
        )
        .expect("gemini url")
        .as_str(),
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
    );
    assert_eq!(strip_json_fence("```json\n{}\n```"), "{}");
    let parsed = parse_openai_chat_response(r#"{"choices":[{"message":{"content":"ok"}}]}"#)
        .expect("choice");
    assert_eq!(parsed.text.as_deref(), Some("ok"));
    let gemini_parsed = parse_gemini_generate_content_response(
        r#"{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"hi"}]}}]}"#,
    )
    .expect("gemini choice");
    assert_eq!(gemini_parsed.text.as_deref(), Some("hi"));

    let live_client = LlmClient::new(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-integration-secret"),
    )
    .expect("client constructs without global crypto provider");
    assert!(!format!("{live_client:?}").contains("sk-integration-secret"));
}

#[cfg(all(feature = "llm", feature = "http-client-router"))]
#[tokio::test]
async fn llm_end_to_end_completion_and_sse_streaming_via_from_router() {
    use axum::Json;
    use axum::body::Body;
    use axum::http::{StatusCode, header};
    use axum::routing::post;
    use serde_json::{Value, json};
    use svrkit::http_client::{JsonTransport, TransportConfig};
    use svrkit::llm::{ChatCompletionRequest, ChatMessage, LlmClient, LlmProvider, StreamEvent};

    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(|Json(payload): Json<Value>| async move {
            if payload["stream"].as_bool() == Some(true) {
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"po\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"ng\"}}]}\n\n",
                    "data: [DONE]\n\n"
                );
                axum::response::IntoResponse::into_response((
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from(sse),
                ))
            } else {
                axum::response::IntoResponse::into_response(Json(
                    json!({ "choices": [{ "message": { "content": "pong" } }] }),
                ))
            }
        }),
    );

    let transport = JsonTransport::from_router(TransportConfig::default(), router);
    let client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-router-secret"),
        transport,
    )
    .expect("router client");

    let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("ping")]);
    let resp = client.complete(&req, None).await.expect("complete");
    assert_eq!(resp.text.as_deref(), Some("pong"));

    let mut stream = client.stream_complete(&req, None).await.expect("stream");
    let mut streamed = String::new();
    let mut saw_done = false;
    while let Some(ev) = stream.next_event().await.expect("event") {
        match ev {
            StreamEvent::Delta(d) => streamed.push_str(&d.text),
            StreamEvent::Done => saw_done = true,
        }
    }
    assert_eq!(streamed, "pong");
    assert!(saw_done);
}

#[cfg(feature = "server")]
#[tokio::test]
async fn graceful_shutdown_times_out_when_connection_stays_open() {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;

    use svrkit::runtime::Lifecycle;
    use svrkit::server::{ServeError, serve_with_graceful_shutdown};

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

#[cfg(feature = "server")]
#[tokio::test]
async fn server_triggers_shutdown_when_supervised_task_fails_early() {
    use std::time::Duration;

    use axum::Router;
    use axum::routing::get;

    use svrkit::runtime::{TaskSupervisionError, TaskSupervisor};
    use svrkit::server::{Server, ServerError, ServerParts};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");

    let server = Server::new(addr).with_drain_timeout(Duration::from_secs(2));
    let err = server
        .serve_with_shutdown(listener, std::future::pending::<()>(), |_ctx| async move {
            let mut supervisor = TaskSupervisor::<String>::new();
            supervisor.spawn_critical("fatal-worker", async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Err("fatal background failure".to_owned())
            });
            let app = Router::new().route("/ping", get(|| async { "pong" }));
            Ok(ServerParts::new(app, supervisor))
        })
        .await
        .expect_err("task failed");

    assert!(matches!(
        err,
        ServerError::Task(TaskSupervisionError::Task(ref msg)) if msg == "fatal background failure"
    ));
}

#[cfg(feature = "server")]
#[tokio::test]
async fn default_server_one_shot_composition_and_full_prelude_work_together() {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{HeaderValue, Request, StatusCode, header};
    use axum::routing::get;
    use serde_json::Value;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tower::ServiceExt as _;

    // Verify all 15 recommended prelude symbols resolve cleanly with default `server` feature.
    use svrkit::prelude::{
        ApiError, ApplicationError, CancellationToken, IdempotencyKey, IntoApiResult,
        ProblemPolicy, ReadinessRegistry, RouteGroup, RouterBuilder, RuntimeEnv, Server,
        ServerError, ServerParts, StartupContext, TaskSupervisor,
    };

    let env: RuntimeEnv = "production".parse().expect("env");
    assert!(env.is_production());
    let idem_key = IdempotencyKey::parse_printable_128("prelude-key-1").expect("key");
    assert_eq!(idem_key.as_str(), "prelude-key-1");
    let cancel = CancellationToken::new();
    assert!(cancel.checkpoint().is_ok());

    fn assert_server_error_type(_: Result<(), ServerError>) {}
    assert_server_error_type(Ok(()));
    let _ok: Result<(), ApiError> = Ok::<(), ApplicationError>(()).into_api();

    // Compare `RouterBuilder::new()` (secure defaults + Problem fallback) vs `RouterBuilder::bare()`.
    let default_app = RouterBuilder::new()
        .group(RouteGroup::new("/api").route(
            "/fail",
            get(|| async {
                Err::<&'static str, ApiError>(ApiError::new(ApplicationError::not_found(
                    "ITEM_MISSING",
                    "Item not found",
                )))
            }),
        ))
        .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
        .build();

    let not_found_default = default_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/does-not-exist")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(not_found_default.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        not_found_default.headers().get(header::CONTENT_TYPE),
        Some(&HeaderValue::from_static("application/problem+json"))
    );
    assert_eq!(
        not_found_default
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
    );
    assert_eq!(
        not_found_default.headers().get(header::X_FRAME_OPTIONS),
        Some(&HeaderValue::from_static("DENY"))
    );

    let api_err_resp = default_app
        .oneshot(
            Request::builder()
                .uri("/api/fail")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(api_err_resp.status(), StatusCode::NOT_FOUND);
    let err_bytes = axum::body::to_bytes(api_err_resp.into_body(), 4096)
        .await
        .expect("body");
    let err_json: Value = serde_json::from_slice(&err_bytes).expect("json");
    assert_eq!(err_json["code"], "ITEM_MISSING");
    assert_eq!(err_json["type"], "urn:demo:problem:item_missing");

    let bare_app = RouterBuilder::bare()
        .route("/ok", get(|| async { "bare-ok" }))
        .build();
    let bare_404 = bare_app
        .oneshot(
            Request::builder()
                .uri("/missing")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("oneshot");
    assert_eq!(bare_404.status(), StatusCode::NOT_FOUND);
    assert!(bare_404.headers().get(header::X_FRAME_OPTIONS).is_none());
    assert!(bare_404.headers().get(header::CONTENT_TYPE).is_none());

    // One-shot Server composition using StartupContext, ReadinessRegistry, health_router,
    // TaskSupervisor, and ServerParts over a real local TCP listener.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<ReadinessRegistry>();

    let server_task = tokio::spawn(async move {
        Server::new(addr)
            .with_drain_timeout(Duration::from_secs(2))
            .serve_with_shutdown(
                listener,
                async move {
                    let _ = stop_rx.await;
                },
                move |ctx: StartupContext| async move {
                    ctx.readiness
                        .register_critical("db", Duration::from_secs(1), || async {
                            Ok::<(), &'static str>(())
                        })
                        .expect("register probe");
                    let _ = ready_tx.send(ctx.readiness.clone());

                    let shutdown = ctx.shutdown.clone();
                    let mut supervisor =
                        TaskSupervisor::<String>::with_lifecycle(Arc::clone(&ctx.lifecycle));
                    supervisor.spawn_critical("bg", async move {
                        shutdown.cancelled().await;
                        Ok(())
                    });

                    let router = RouterBuilder::new()
                        .with_health("demo-svc", "0.6.0", &ctx.readiness)
                        .with_problem_policy(ProblemPolicy::new("urn:demo:problem:"))
                        .build();

                    Ok(ServerParts::new(router, supervisor))
                },
            )
            .await
    });

    let registry = ready_rx.await.expect("registry");
    tokio::time::timeout(Duration::from_secs(1), async {
        while !registry.is_ready() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("startup probe should mark registry ready");

    let mut stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
    stream
        .write_all(b"GET /health/ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write");
    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await.expect("read");
    let text = String::from_utf8(raw_resp).expect("utf8");
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(text.contains("\"code\":\"SERVICE_READY\""));
    assert!(
        text.to_ascii_lowercase()
            .contains("x-content-type-options: nosniff")
    );

    let _ = stop_tx.send(());
    server_task.await.expect("join").expect("clean shutdown");
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn http_stack_observation_and_admission_compose_end_to_end() {
    use std::time::Duration;

    use axum::body::Body;
    use axum::extract::Request as AxumRequest;
    use axum::http::{HeaderValue, Method, Request, StatusCode, header};
    use axum::routing::post;
    use tower::ServiceExt as _;

    use svrkit::axum::headers::{
        PROBLEM_JSON_CONTENT_TYPE, bearer_token_strict, cookie_value, extract_optional_bearer_str,
        parse_basic_auth_str, valid_ascii_header_token,
    };
    use svrkit::axum::middleware::admission::{
        BoundedJsonWriter, ConcurrencyBudget, ResponseSlot, json_bytes_response, read_bounded_body,
    };
    use svrkit::axum::observation::{generate_correlation_id, route_template, target_uri};
    use svrkit::axum::routing::RouterBuilder;
    use svrkit::axum::security::cors::CorsPolicy;
    use svrkit::axum::stack::HttpDefaults;
    use svrkit::http::origin::{OriginTlsPolicy, OriginValidationError, validate_allowed_origins};
    use svrkit::runtime::{Lifecycle, ReadinessRegistry};

    let clock = EpochClock::fixed_millis(1_760_000_000_123);
    let budget = ConcurrencyBudget::new(2);
    let allowed = vec!["https://web.example.com".to_owned()];
    validate_allowed_origins(&allowed, OriginTlsPolicy::RequireHttps).expect("valid origins");
    let cors = CorsPolicy::rest(&allowed, "x-csrf-token", &[])
        .build()
        .expect("cors");

    let app = RouterBuilder::new()
        .route(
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
                        let cancel = CancellationToken::new();
                        let corr = generate_correlation_id(clock.now_millis());
                        let payload = serde_json::json!({
                            "route": route,
                            "target": target,
                            "token": token,
                            "len": raw.len(),
                            "correlationId": corr,
                        });
                        let bytes = BoundedJsonWriter::encode_value(&payload, 1024, &cancel)
                            .expect("encode");
                        json_bytes_response(slot.retain_vec(bytes))
                    }
                }
            }),
        )
        .with_defaults(
            HttpDefaults::default()
                .with_cors(Some(cors))
                .with_max_body_bytes(Some(1024)),
        )
        .build();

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
    assert_eq!(
        response.headers().get(header::X_CONTENT_TYPE_OPTIONS),
        Some(&HeaderValue::from_static("nosniff"))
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

    // Headers + origin + readiness registry contracts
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
    let registry = ReadinessRegistry::new(lc.signal());
    registry
        .register_critical("primary-db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register probe");
    assert!(!registry.is_ready());
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn test_support_helpers_and_app_builder_work_from_external_integration_test() {
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::routing::get;
    use serde_json::Value;

    use svrkit::axum::health::health_router;
    use svrkit::axum::observation::ObservationConfig;
    use svrkit::axum::routing::RouterBuilder;
    use svrkit::axum::stack::HttpDefaults;
    use svrkit::testing::{TestClient, TestContext};

    let ctx = TestContext::new(1_760_000_000_000);
    assert!(!ctx.shutdown().is_shutting_down());
    ctx.readiness()
        .register_critical("db", Duration::from_secs(1), || async {
            Ok::<(), &'static str>(())
        })
        .expect("register probe");

    let app = RouterBuilder::new()
        .route("/ok", get(|| async { "ok" }))
        .build();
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

    let built = RouterBuilder::new()
        .merge_stateless(health_router(
            "svrkit-demo",
            "0.3.0",
            ctx.readiness().clone(),
        ))
        .with_defaults(HttpDefaults::default().with_trace(false))
        .with_observation(ObservationConfig::new().with_clock(ctx.clock().clone()))
        .build();

    let client = TestClient::with_clock(built, 1_760_000_000_000);
    client.advance_clock(Duration::from_millis(500));
    assert_eq!(client.clock().now_millis(), 1_760_000_000_500);

    // Before first probe refresh -> 503 SERVICE_NOT_READY Problem Details + baseline security headers.
    let r1 = client
        .get("/health/ready")
        .correlation_id("corr-int-1")
        .send()
        .await;
    let problem = r1.assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");
    assert_eq!(problem.correlation_id, "corr-int-1");
    assert_eq!(r1.header_str("cache-control"), Some("no-store"));
    assert_eq!(r1.header_str("x-content-type-options"), Some("nosniff"));

    // Refresh readiness probes -> 200 SERVICE_READY.
    let report = ctx.readiness().refresh_all().await;
    assert!(report.public.ready);

    let r2 = client.get("/health/ready").send().await;
    r2.assert_status(StatusCode::OK);
    assert!(r2.correlation_id().is_some());
    let ready_json: Value = r2.json().expect("ready json");
    assert_eq!(ready_json["code"], "SERVICE_READY");
    assert_eq!(ready_json["service"], "svrkit-demo");

    // Liveness endpoint returns 200 SERVICE_LIVE.
    let live = client.get("/health/live").send().await;
    live.assert_status(StatusCode::OK);
    let live_json: Value = live.json().expect("live json");
    assert_eq!(live_json["code"], "SERVICE_LIVE");

    // Shutdown immediately flips readiness back to 503 SERVICE_NOT_READY.
    ctx.begin_shutdown();
    assert!(ctx.shutdown().is_shutting_down());
    client
        .get("/health/ready")
        .send()
        .await
        .assert_problem(StatusCode::SERVICE_UNAVAILABLE, "SERVICE_NOT_READY");

    // `RouterBuilder::bare()` keeps raw Axum behavior (no implicit security headers / problem fallback).
    let bare_client = TestClient::new(
        RouterBuilder::bare()
            .route("/ping", get(|| async { "pong" }))
            .build(),
    );
    let bare_ok = bare_client.get("/ping").send().await;
    bare_ok.assert_status(StatusCode::OK);
    assert_eq!(bare_ok.header_str("x-frame-options"), None);
    let bare_404 = bare_client.get("/unknown").send().await;
    bare_404.assert_status(StatusCode::NOT_FOUND);
    assert_eq!(bare_404.header_str("content-type"), None);
}

#[cfg(all(feature = "testing", feature = "openapi-axum"))]
#[tokio::test]
async fn openapi_audited_router_composes_into_router_builder() {
    use axum::http::StatusCode;
    use serde_json::{Value, json};

    use svrkit::axum::routing::RouterBuilder;
    use svrkit::openapi::openapi_router;
    use svrkit::testing::TestContext;

    let doc = json!({
        "openapi": "3.1.0",
        "info": { "title": "Svrkit Demo", "version": "0.3.0" },
        "paths": {
            "/health/live": {
                "get": {
                    "operationId": "healthLive",
                    "responses": { "200": { "description": "ok" } }
                }
            }
        }
    });

    let spec_router = openapi_router("/openapi.json", &doc).expect("valid openapi 3.1 doc");
    let client = TestContext::new(1_760_000_000_000)
        .build_stateless_app(|_ctx, app| app.merge_stateless(spec_router));

    let resp = client.get("/openapi.json").send().await;
    resp.assert_status(StatusCode::OK);
    assert_eq!(resp.header_str("cache-control"), Some("no-store"));
    let body: Value = resp.json().expect("openapi json");
    assert_eq!(body["openapi"], "3.1.0");
    assert_eq!(body["info"]["title"], "Svrkit Demo");

    // Ensure `RouterBuilder::new()` accepts direct merge_stateless as well.
    let _ = RouterBuilder::new()
        .merge_stateless(openapi_router("/openapi.json", &doc).expect("valid"))
        .build();
}

#[cfg(feature = "postgres")]
#[test]
fn postgres_sqlstate_classification_lives_in_db_adapter() {
    use svrkit::db::{classify_sqlstate, classify_sqlstate_in_phase};

    assert_eq!(classify_sqlstate("40001"), RetryClass::Transient);
    assert_eq!(classify_sqlstate("40P01"), RetryClass::Transient);
    assert_eq!(classify_sqlstate("23505"), RetryClass::Permanent);
    assert_eq!(classify_sqlstate("08007"), RetryClass::UnknownOutcome);
    assert_eq!(
        classify_sqlstate_in_phase("08006", CommitPhase::BeforeCommit),
        RetryClass::Transient
    );
    assert_eq!(
        classify_sqlstate_in_phase("08006", CommitPhase::DuringCommit),
        RetryClass::UnknownOutcome
    );
}

#[cfg(feature = "mcp-gateway")]
#[test]
fn mcp_gateway_maps_bare_error_kinds_and_redacts_internal_errors_fail_closed() {
    use svrkit::mcp_gateway::{
        ErrorCode, McpErrorPolicy, map_application_error_to_jsonrpc,
        map_application_error_to_jsonrpc_with_policy,
    };

    let unsupported = ApplicationError::new(
        ErrorKind::UnsupportedOperation,
        "UNSUPPORTED_OP",
        "Method not supported",
    );
    let mapped_unsupported = map_application_error_to_jsonrpc(&unsupported);
    assert_eq!(mapped_unsupported.code, ErrorCode::METHOD_NOT_FOUND);
    let unsupported_data = mapped_unsupported.data.expect("public data");
    assert_eq!(unsupported_data["code"], "UNSUPPORTED_OP");
    assert_eq!(unsupported_data["status"], 405);

    let missing = ApplicationError::not_found("DOC_MISSING", "Document missing");
    let mapped_missing = map_application_error_to_jsonrpc(&missing);
    assert_eq!(mapped_missing.code, ErrorCode::RESOURCE_NOT_FOUND);
    assert_eq!(mapped_missing.data.expect("data")["status"], 404);

    let invalid = ApplicationError::validation("BAD_ARG", "Invalid argument");
    let mapped_invalid = map_application_error_to_jsonrpc(&invalid);
    assert_eq!(mapped_invalid.code, ErrorCode::INVALID_PARAMS);

    // Internal, ServiceNotReady, and DataIntegrityError all fail closed with zero diagnostics.
    let internal = ApplicationError::internal("DB_FAIL", "postgres://secret@db/prod")
        .with_detail("sensitive sql");
    let not_ready = ApplicationError::service_not_ready("Service not ready");
    let corrupt = ApplicationError::bad_request("IGNORED", "Ignored")
        .with_source(DataIntegrityError::new("items", "state", "corrupt"));

    for err in [&internal, &not_ready, &corrupt] {
        let mapped = map_application_error_to_jsonrpc(err);
        assert_eq!(mapped.code, ErrorCode::INTERNAL_ERROR);
        assert_eq!(mapped.message, "Internal error");
        assert!(mapped.data.is_none());
    }

    let policy = McpErrorPolicy::default().with_title_in_data(true);
    let mapped_with_policy = map_application_error_to_jsonrpc_with_policy(&internal, &policy);
    assert_eq!(mapped_with_policy.code, ErrorCode::INTERNAL_ERROR);
    let data = mapped_with_policy.data.expect("redacted static data");
    assert_eq!(data["code"], "INTERNAL_ERROR");
    assert!(!data.to_string().contains("secret"));
}

#[cfg(feature = "toml")]
#[test]
fn config_first_toml_loader_and_secret_only_dotenv_compose_end_to_end() {
    use std::collections::HashMap;

    use svrkit::config::{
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

#[cfg(all(
    feature = "workflow",
    feature = "outbox",
    feature = "sqlite",
    feature = "notify-http",
    feature = "http-client-router"
))]
#[tokio::test]
async fn workflow_outbox_notify_end_to_end_contract() {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use svrkit::core::outbox::{OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxTopic};
    use svrkit::core::{ClassifyRetry, EpochMs, EpochSecs};
    use svrkit::db::{Db, DbOutboxPoolStore, DbOutboxStore, outbox_jobs_migration};
    use svrkit::http::webhook::{
        DEFAULT_WEBHOOK_SIGNATURE_HEADER, ReplayWindow, verify_hmac_webhook_header,
    };
    use svrkit::http_client::{HttpBaseUrl, JsonTransport, TransportConfig};
    use svrkit::notify::{
        ChannelRouter, NotificationMessage, OutboundUrlPolicy, WebhookChannel, WebhookChannelConfig,
    };
    use svrkit::runtime::{OutboxWorker, OutboxWorkerConfig};
    use svrkit::workflow::sql::SqlWorkflowStore;
    use svrkit::workflow::{
        ApprovalCommand, ApprovalInstance, ApprovalPolicy, ApprovalStatus, ApprovalStepMode,
        ApprovalStepSpec,
    };

    let db = Db::open_in_memory().await.expect("open sqlite");
    let wf_store = SqlWorkflowStore::new();
    db.migrate(&[outbox_jobs_migration(1), wf_store.migration(2)])
        .await
        .expect("migrate");

    let now = EpochMs::from_millis(1_700_000_000_000);
    let policy = ApprovalPolicy::new(vec![ApprovalStepSpec::new(
        "finance",
        ApprovalStepMode::AnyOf,
        vec!["approver-1".to_owned()],
    )]);

    // 1. Pure workflow start + atomic DB persist + transactional outbox enqueue in one tx.
    let created = ApprovalInstance::start("apr-e2e-1", "po", "po-99", "requester-1", policy, now)
        .expect("start");
    let topic = OutboxTopic::parse("notify.approval").expect("topic");
    let outbox_spec = OutboxJobSpec::new(
        topic,
        serde_json::json!({
            "route": "ops-webhook",
            "recipient": "approver-1",
            "subject": "Approval requested for po-99",
            "body": "Please review purchase order po-99"
        }),
        now,
    )
    .with_dedup_key("apr-e2e-1:v1")
    .expect("dedup");

    {
        let mut tx = db.begin().await.expect("begin tx");
        SqlWorkflowStore::create_instance(&mut tx, &created)
            .await
            .expect("create wf");
        DbOutboxStore::enqueue(&mut tx, "job-e2e-1", &outbox_spec, now)
            .await
            .expect("enqueue outbox");
        tx.commit().await.expect("atomic commit");
    }

    // 2. Capture signed webhook delivery over zero-port in-memory router.
    type CapturedDelivery = (String, Vec<u8>);
    let received: Arc<Mutex<Vec<CapturedDelivery>>> = Arc::new(Mutex::new(Vec::new()));
    let recv_clone = Arc::clone(&received);
    let webhook_app = axum::Router::new().route(
        "/events",
        post(move |headers: HeaderMap, body: axum::body::Bytes| {
            let recv = Arc::clone(&recv_clone);
            async move {
                let sig = headers
                    .get("x-webhook-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                recv.lock().expect("lock").push((sig, body.to_vec()));
                (StatusCode::OK, "accepted")
            }
        }),
    );

    let secret = SecretString::from_str_value("whsec_e2e_secret");
    let clock = EpochClock::fixed_millis(now.as_millis());
    let transport = JsonTransport::from_router(TransportConfig::default(), webhook_app);
    let wh_cfg = WebhookChannelConfig::new(
        HttpBaseUrl::parse("https://hooks.example.com/events").expect("url"),
        OutboundUrlPolicy::default().allow_host("hooks.example.com"),
    )
    .expect("wh_cfg")
    .with_signing_secret(secret.clone())
    .with_clock(clock.clone());
    let router = Arc::new(ChannelRouter::new().register(
        "ops-webhook",
        Arc::new(WebhookChannel::new(transport, wh_cfg)),
    ));

    // 3. Drive OutboxWorker once -> delivers signed webhook & acks outbox job.
    let worker = OutboxWorker::new(
        DbOutboxPoolStore::new(db.clone()),
        {
            let router = Arc::clone(&router);
            move |job: OutboxJob| {
                let router = Arc::clone(&router);
                async move {
                    let route = job.payload["route"].as_str().unwrap_or("");
                    let msg = NotificationMessage::new(
                        job.id.clone(),
                        job.payload["recipient"].as_str().unwrap_or(""),
                        job.payload["subject"].as_str().unwrap_or(""),
                        job.payload["body"].as_str().unwrap_or(""),
                        job.created_at,
                    )
                    .expect("msg");
                    match router.send(route, &msg).await {
                        Ok(_) => OutboxDispatchOutcome::Ack,
                        Err(err) => OutboxDispatchOutcome::Fail {
                            retry_class: err.retry_class(),
                            reason: err.to_string(),
                        },
                    }
                }
            }
        },
        clock,
        OutboxWorkerConfig::new("e2e-worker").expect("worker cfg"),
    );

    let summary = worker.run_once().await.expect("run_once");
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.acked, 1);

    {
        let deliveries = received.lock().expect("lock");
        assert_eq!(deliveries.len(), 1);
        assert!(
            verify_hmac_webhook_header(
                core::slice::from_ref(&secret),
                DEFAULT_WEBHOOK_SIGNATURE_HEADER,
                &deliveries[0].0,
                &deliveries[0].1,
                EpochSecs::from_secs(1_700_000_005).to_ms(),
                ReplayWindow::from_secs(300),
            )
            .is_ok()
        );
    }

    // 4. Approve the workflow instance and verify optimistic-concurrency commit.
    let loaded = {
        let mut tx = db.begin_read().await.expect("begin read");
        SqlWorkflowStore::load_instance(&mut tx, "apr-e2e-1")
            .await
            .expect("load")
            .expect("exists")
    };
    let approved = loaded
        .apply(ApprovalCommand::Approve {
            actor_id: "approver-1".to_owned(),
            comment: Some("approved".to_owned()),
            now: EpochMs::from_millis(now.as_millis() + 1_000),
        })
        .expect("approve");
    assert_eq!(approved.next.status, ApprovalStatus::Approved);
    {
        let mut tx = db.begin().await.expect("begin write");
        SqlWorkflowStore::commit_transition(&mut tx, loaded.version, &approved)
            .await
            .expect("commit approval");
        tx.commit().await.expect("commit");
    }
    db.close().await;
}

#[cfg(all(feature = "money", feature = "axum", feature = "http-client-router"))]
#[tokio::test]
async fn money_outbound_policy_send_raw_and_verified_webhook_contract() {
    use std::sync::Arc;

    use axum::Json;
    use axum::body::Bytes;
    use axum::http::StatusCode;
    use axum::routing::post;
    use serde_json::{Value, json};
    use svrkit::axum::response::ApiError;
    use svrkit::axum::webhook::{VerifiedWebhook, WebhookVerifyConfig, WebhookVerifyLayer};
    use svrkit::core::EpochSecs;
    use svrkit::core::money::{
        BasisPoints, CurrencyCode, MinorAmount, Money, RoundingMode, allocate_weighted,
    };
    use svrkit::http::{
        HmacSha256WebhookVerifier, OutboundUrlPolicy, ReplayWindow, sign_hmac_webhook_payload,
    };
    use svrkit::http_client::{
        HttpBaseUrl, HttpMethod, JsonTransport, RequestOptions, TransportConfig,
    };

    // 1. Exact money arithmetic & 100%-conserving allocation.
    let total = Money::from_minor(10_000, CurrencyCode::CNY);
    let fee = total
        .apply_bps(
            BasisPoints::new(60).expect("60 bps"),
            RoundingMode::HalfEven,
        )
        .expect("fee");
    assert_eq!(fee.amount(), MinorAmount(60));
    let split = allocate_weighted(total.amount(), &[1, 2, 3]).expect("weighted split");
    assert_eq!(split.iter().map(|m| m.as_i64()).sum::<i64>(), 10_000);

    // 2. OutboundUrlPolicy validates gateway host before outbound send_raw.
    let policy = OutboundUrlPolicy::default().allow_host("hooks.gateway.example");
    let url = HttpBaseUrl::parse("https://hooks.gateway.example/v1/webhooks").expect("url");
    assert_eq!(
        policy.check_url(url.as_str()).expect("allowed host"),
        "hooks.gateway.example"
    );

    // 3. VerifiedWebhook + send_raw roundtrip over zero-port in-memory router.
    let secret = SecretString::from_str_value("whsec_phase1_e2e");
    let clock = EpochClock::fixed_millis(1_700_000_030_000);
    let verifier = Arc::new(
        HmacSha256WebhookVerifier::new("gateway", secret.clone())
            .with_event_id_header("x-event-id")
            .with_replay_window(ReplayWindow::from_secs(300)),
    );
    let app = axum::Router::new()
        .route(
            "/v1/webhooks",
            post(|hook: VerifiedWebhook| async move {
                let body: Value = hook.json()?;
                Ok::<_, ApiError>((
                    StatusCode::ACCEPTED,
                    [("x-ack-provider", hook.meta.provider)],
                    Json(json!({
                        "event_id": hook.meta.event_id,
                        "amount_minor": body["amount_minor"],
                    })),
                ))
            }),
        )
        .layer(WebhookVerifyLayer::new(
            WebhookVerifyConfig::new(verifier)
                .with_clock(clock)
                .with_max_body_bytes(4096),
        ));

    let payload = br#"{"amount_minor":10000}"#;
    let sig = sign_hmac_webhook_payload(&secret, EpochSecs::from_secs(1_700_000_000), payload);
    let transport = JsonTransport::from_router(TransportConfig::default(), app);

    let opts = RequestOptions::new()
        .with_header("x-webhook-signature", sig)
        .with_header("x-event-id", "evt-phase1-1")
        .with_query_param("mode", "live");
    assert_eq!(
        url.canonical_path_and_query(&[("mode".to_owned(), "live".to_owned())]),
        "/v1/webhooks?mode=live"
    );

    let raw = transport
        .send_raw(
            HttpMethod::Post,
            &url,
            Some(Bytes::from_static(payload)),
            &opts,
        )
        .await
        .expect("send_raw");
    assert_eq!(raw.status(), 202);
    assert_eq!(raw.header("x-ack-provider"), Some("gateway"));
    let ack: Value = raw.json().expect("ack json");
    assert_eq!(ack["event_id"], "evt-phase1-1");
    assert_eq!(ack["amount_minor"], 10_000);

    // Invalid signature returns 401 RFC 9457 Problem via send_raw without dropping body.
    let bad_raw = transport
        .send_raw(
            HttpMethod::Post,
            &url,
            Some(Bytes::from_static(payload)),
            &RequestOptions::new().with_header("x-webhook-signature", "t=1700000000,v1=deadbeef"),
        )
        .await
        .expect("401 raw response");
    assert_eq!(bad_raw.status(), 401);
    let bad_json: Value = bad_raw.json().expect("problem json");
    assert_eq!(bad_json["code"], "WEBHOOK_SIGNATURE_INVALID");
}

#[cfg(all(
    feature = "ledger",
    feature = "payment",
    feature = "outbox",
    feature = "sqlite"
))]
#[tokio::test]
async fn payment_ledger_outbox_single_tx_unknown_outcome_and_corrupt_fact_contract() {
    use std::sync::Arc;

    use svrkit::core::money::{CurrencyCode, NonNegativeMinorAmount};
    use svrkit::core::outbox::{OutboxJobSpec, OutboxTopic};
    use svrkit::core::{ClassifyRetry, EpochMs, RetryClass, contains_corrupt_fact};
    use svrkit::db::{Db, DbOutboxStore, DbQuery, outbox_jobs_migration};
    use svrkit::ledger::sql::SqlLedgerStore;
    use svrkit::ledger::{
        AccountBalancePolicy, JournalDraft, NewLedgerAccount, NormalBalance, PostingLine,
    };
    use svrkit::payment::sql::SqlPaymentStore;
    use svrkit::payment::{
        ChargeCreated, ConvergenceEffect, CreateChargeRequest, CreateRefundRequest,
        DynPaymentGateway, GatewayError, LocalSettlementRecord, NextAction, PaymentDomainEvent,
        PaymentGateway, PaymentStatus, ProviderChargeSnapshot, ProviderChargeStatus,
        ProviderEventReceipt, ProviderRefundSnapshot, ProviderRefundStatus,
        ProviderSettlementRecord, QueryChargeRequest, QueryRefundRequest, RefundCreated,
        reconcile_settlements,
    };

    /// Deterministic in-memory gateway exercising RPITIT `PaymentGateway` -> `Arc<dyn DynPaymentGateway>`.
    struct StubGateway;

    impl PaymentGateway for StubGateway {
        fn provider_name(&self) -> &str {
            "stub-gw"
        }

        async fn create_charge(
            &self,
            _request: &CreateChargeRequest,
        ) -> Result<ChargeCreated, GatewayError> {
            // Simulate outbound network timeout -> UnknownOutcome (forbids blind re-charge).
            Err(GatewayError::UnknownOutcome {
                detail: "gateway socket timed out".to_owned(),
            })
        }

        async fn query_charge(
            &self,
            request: &QueryChargeRequest,
        ) -> Result<ProviderChargeSnapshot, GatewayError> {
            Ok(ProviderChargeSnapshot {
                merchant_trade_no: request.merchant_trade_no.clone(),
                provider_trade_no: Some("gw-tx-777".to_owned()),
                currency: CurrencyCode::CNY,
                amount: NonNegativeMinorAmount::new(2_500).expect("2500"),
                status: ProviderChargeStatus::Succeeded,
                occurred_at: EpochMs::from_millis(1_700_000_005_000),
            })
        }

        async fn create_refund(
            &self,
            _request: &CreateRefundRequest,
        ) -> Result<RefundCreated, GatewayError> {
            Ok(RefundCreated {
                provider_refund_no: Some("gw-rf-888".to_owned()),
                status: ProviderRefundStatus::Succeeded,
            })
        }

        async fn query_refund(
            &self,
            request: &QueryRefundRequest,
        ) -> Result<ProviderRefundSnapshot, GatewayError> {
            Ok(ProviderRefundSnapshot {
                merchant_refund_no: request.merchant_refund_no.clone(),
                merchant_trade_no: request.merchant_trade_no.clone(),
                provider_refund_no: Some("gw-rf-888".to_owned()),
                currency: CurrencyCode::CNY,
                amount: NonNegativeMinorAmount::new(1_000).expect("1000"),
                status: ProviderRefundStatus::Succeeded,
                occurred_at: EpochMs::from_millis(1_700_000_010_000),
            })
        }
    }

    let db = Db::open_in_memory().await.expect("open");
    db.migrate(&[
        outbox_jobs_migration(1),
        SqlLedgerStore::new().migration(2),
        SqlPaymentStore::new().migration(3),
    ])
    .await
    .expect("migrate");

    let t0 = EpochMs::from_millis(1_700_000_000_000);
    let amt = NonNegativeMinorAmount::new(2_500).expect("2500");

    // Seed accounts + Tx1: create PaymentIntent in PendingSubmission and release DB lock.
    {
        let mut tx = db.begin().await.expect("tx1 begin");
        SqlLedgerStore::create_account(
            &mut tx,
            &NewLedgerAccount::new(
                "asset:gateway_clearing",
                CurrencyCode::CNY,
                NormalBalance::Debit,
                AccountBalancePolicy::Unrestricted,
            )
            .expect("clearing"),
            t0,
        )
        .await
        .expect("create clearing");
        SqlLedgerStore::create_account(
            &mut tx,
            &NewLedgerAccount::new(
                "liability:merchant_payable",
                CurrencyCode::CNY,
                NormalBalance::Credit,
                AccountBalancePolicy::NonNegativeAvailable,
            )
            .expect("payable"),
            t0,
        )
        .await
        .expect("create payable");
        SqlPaymentStore::create_payment_intent(
            &mut tx,
            "pi-e2e-1",
            "mtn-e2e-1",
            "stub-gw",
            CurrencyCode::CNY,
            amt,
            t0,
        )
        .await
        .expect("create payment intent");
        tx.commit().await.expect("tx1 commit");
    }

    // Lock-free outbound RPC via object-safe Arc<dyn DynPaymentGateway>.
    let gw: Arc<dyn DynPaymentGateway> = Arc::new(StubGateway);
    let charge_err = gw
        .create_charge(&CreateChargeRequest {
            merchant_trade_no: "mtn-e2e-1".to_owned(),
            currency: CurrencyCode::CNY,
            amount: amt,
            description: "order-1".to_owned(),
            notify_url: None,
            expires_at: None,
            channel_params: serde_json::Value::Null,
        })
        .await
        .expect_err("timeout -> unknown outcome");
    assert_eq!(charge_err.retry_class(), RetryClass::UnknownOutcome);

    // Tx2: record OutcomeUnknown.
    {
        let mut tx = db.begin().await.expect("tx2 begin");
        let conv = SqlPaymentStore::record_charge_submission(
            &mut tx,
            "mtn-e2e-1",
            None,
            true,
            EpochMs::from_millis(t0.as_millis() + 1_000),
        )
        .await
        .expect("record submission");
        assert_eq!(conv.next.status(), PaymentStatus::OutcomeUnknown);
        tx.commit().await.expect("tx2 commit");
    }

    // Recover by querying with merchant_trade_no (provider_trade_no is None).
    let snap = gw
        .query_charge(&QueryChargeRequest {
            merchant_trade_no: "mtn-e2e-1".to_owned(),
            provider_trade_no: None,
        })
        .await
        .expect("query_charge");
    let _ = NextAction::None;

    // Single atomic DbTx: provider_event_id dedup + payment convergence + ledger journal + outbox!
    {
        let mut tx = db.begin().await.expect("tx3 begin");
        let receipt = SqlPaymentStore::record_provider_event_once(
            &mut tx,
            "stub-gw",
            "evt-pay-1",
            "sha256-demo",
            snap.occurred_at,
        )
        .await
        .expect("record provider event");
        assert_eq!(receipt, ProviderEventReceipt::FirstSeen);

        let conv = SqlPaymentStore::converge_payment(&mut tx, &snap, snap.occurred_at)
            .await
            .expect("converge payment");
        assert_eq!(conv.effect, ConvergenceEffect::Transitioned);
        assert!(matches!(
            conv.event,
            Some(PaymentDomainEvent::PaymentSucceeded {
                captured_minor: 2_500,
                ..
            })
        ));

        let journal = JournalDraft::new(
            "jrnl-pay-1",
            "jk-pay-1",
            CurrencyCode::CNY,
            vec![
                PostingLine::debit("asset:gateway_clearing", amt).expect("d"),
                PostingLine::credit("liability:merchant_payable", amt).expect("c"),
            ],
            snap.occurred_at,
        );
        SqlLedgerStore::post_journal(&mut tx, &journal)
            .await
            .expect("ledger post");

        let spec = OutboxJobSpec::new(
            OutboxTopic::parse("payment.succeeded").expect("topic"),
            serde_json::to_value(&conv.event).expect("event json"),
            snap.occurred_at,
        )
        .with_dedup_key("pi-e2e-1:succeeded")
        .expect("dedup");
        DbOutboxStore::enqueue(&mut tx, "ob-pay-1", &spec, snap.occurred_at)
            .await
            .expect("outbox");
        tx.commit()
            .await
            .expect("atomic convergence + ledger + outbox");
    }

    // Reconcile local vs provider statement -> clean.
    let report = reconcile_settlements(
        &[LocalSettlementRecord {
            merchant_trade_no: "mtn-e2e-1".to_owned(),
            currency: CurrencyCode::CNY,
            amount_minor: 2_500,
            status: PaymentStatus::Succeeded,
        }],
        &[ProviderSettlementRecord {
            merchant_trade_no: "mtn-e2e-1".to_owned(),
            provider_trade_no: Some("gw-tx-777".to_owned()),
            currency: CurrencyCode::CNY,
            amount_minor: 2_500,
            status: ProviderChargeStatus::Succeeded,
        }],
    );
    assert!(report.is_clean());
    assert_eq!(report.matched_count, 1);

    // CorruptFact short-circuit: tamper status column directly -> DataIntegrityError + RetryClass::Permanent.
    {
        let mut tx = db.begin().await.expect("corrupt tx");
        tx.execute(DbQuery::new("PRAGMA ignore_check_constraints = ON"))
            .await
            .expect("pragma");
        tx.execute(
            DbQuery::new("UPDATE payment_intents SET captured_minor = $1 WHERE intent_id = $2")
                .bind(999_i64)
                .bind("pi-e2e-1"),
        )
        .await
        .expect("corrupt row");
        tx.commit().await.expect("commit corrupt");
    }

    let err = {
        let mut tx = db.begin_read().await.expect("read tx");
        SqlPaymentStore::load_payment(&mut tx, "pi-e2e-1")
            .await
            .expect_err("corrupt row must fail closed")
    };
    assert!(contains_corrupt_fact(&err));
    assert_eq!(err.retry_class(), RetryClass::Permanent);
    db.close().await;
}

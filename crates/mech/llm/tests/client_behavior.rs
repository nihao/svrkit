#![cfg(feature = "http-client")]
#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
//! Behavioral integration tests for `svrkit-llm` covering unified `LlmClient` construction,
//! multi-protocol completion & SSE streaming, cancellation, timeout/size bounds, secret redaction,
//! and absence of implicit retries via real in-process `axum::Router` endpoints.

use std::fmt::Debug;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use bytes::Bytes;
use serde_json::{Value, json};
use svrkit_core::SecretString;
use svrkit_http_client::{HttpBaseUrlError, HttpClientConfig, TransportError};
use svrkit_llm::{
    ChatCompletionRequest, ChatMessage, DEFAULT_LLM_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, LlmClient,
    LlmError, LlmEventStream, LlmProvider, ProtocolError, StreamEvent,
    resolve_gemini_generate_content_url, resolve_openai_chat_completions_url, strip_json_fence,
};
use svrkit_runtime::cancel::CancellationToken;
use tokio::sync::mpsc;

struct ReceiverStream<T>(mpsc::Receiver<T>);

impl<T> futures_core::Stream for ReceiverStream<T> {
    type Item = T;
    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

fn assert_client_traits<T: Clone + Debug + Send + Sync + 'static>() {}
fn assert_error_traits<E: std::error::Error + Debug + Send + Sync + 'static>() {}
fn assert_stream_traits<S: Debug + Send>() {}

#[test]
fn client_construction_trait_contracts_and_secret_redaction() {
    assert_client_traits::<LlmClient>();
    assert_error_traits::<LlmError>();
    assert_error_traits::<ProtocolError>();
    assert_stream_traits::<LlmEventStream>();

    assert_eq!(DEFAULT_LLM_TIMEOUT, Duration::from_secs(12));
    assert_eq!(DEFAULT_MAX_RESPONSE_BYTES, 4 * 1024 * 1024);

    let url = resolve_openai_chat_completions_url("https://api.example.com/v1").unwrap();
    assert_eq!(url.as_str(), "https://api.example.com/v1/chat/completions");
    assert_eq!(strip_json_fence("```json\n{}\n```"), "{}");

    let openai = LlmClient::new(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-contract-secret"),
    )
    .unwrap()
    .with_timeout(Duration::from_secs(5))
    .with_first_byte_timeout(Duration::from_secs(2))
    .with_chunk_idle_timeout(Duration::from_secs(3))
    .with_max_response_bytes(1024);
    assert_eq!(openai.provider(), LlmProvider::OpenAiChat);
    assert_eq!(
        openai.endpoint_url(),
        "https://api.example.com/v1/chat/completions"
    );
    assert!(!format!("{openai:?}").contains("sk-contract-secret"));

    let gemini = LlmClient::new(
        LlmProvider::Gemini,
        "https://generativelanguage.googleapis.com",
        SecretString::from_str_value("AIza-contract-secret"),
    )
    .unwrap();
    assert_eq!(gemini.provider(), LlmProvider::Gemini);
    assert_eq!(
        gemini.endpoint_url(),
        "https://generativelanguage.googleapis.com"
    );
    assert!(!format!("{gemini:?}").contains("AIza-contract-secret"));

    // Invalid URLs and model names fail closed without echoing credentials.
    let secret = "embedded-secret-pass";
    let bad_url_err = LlmClient::new(
        LlmProvider::OpenAiChat,
        format!("https://user:{secret}@api.example.com/v1"),
        SecretString::from_str_value("sk-unused"),
    )
    .expect_err("userinfo must be rejected");
    assert_eq!(
        bad_url_err,
        LlmError::Protocol(ProtocolError::InvalidUrl(
            HttpBaseUrlError::UserinfoForbidden
        ))
    );
    assert!(!format!("{bad_url_err} | {bad_url_err:?}").contains(secret));

    assert_eq!(
        resolve_gemini_generate_content_url("https://generativelanguage.googleapis.com", "../bad"),
        Err(ProtocolError::InvalidModel)
    );
}

#[tokio::test]
async fn complete_surfaces_structured_cancellation_and_protocol_errors() {
    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            match body["model"].as_str().unwrap_or("") {
                "empty" => Json(json!({ "choices": [] })).into_response(),
                "invalid-json" => (StatusCode::OK, "NOT_JSON_RAW_SECRET_BODY").into_response(),
                _ => Json(json!({
                    "choices": [{ "message": { "content": "```json\n{\"ok\":true}\n```" } }]
                }))
                .into_response(),
            }
        }),
    );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
    let client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-secret-key"),
        transport,
    )
    .unwrap();

    let empty_req = ChatCompletionRequest::new("empty", vec![ChatMessage::user("hi")]);
    let token = CancellationToken::new();
    token.cancel();
    let cancel_err = client
        .complete(&empty_req, Some(token))
        .await
        .expect_err("pre-cancelled token must abort");
    assert!(cancel_err.is_cancelled());
    assert_eq!(cancel_err, LlmError::Transport(TransportError::Cancelled));

    let proto_err = client
        .complete(&empty_req, None)
        .await
        .expect_err("empty choices must surface ProtocolError");
    assert_eq!(proto_err, LlmError::Protocol(ProtocolError::EmptyResponse));

    let bad_json_req = ChatCompletionRequest::new("invalid-json", vec![ChatMessage::user("hi")]);
    let json_err = client
        .complete(&bad_json_req, None)
        .await
        .expect_err("invalid JSON must surface ProtocolError");
    assert_eq!(json_err, LlmError::Protocol(ProtocolError::InvalidJson));
    assert!(!format!("{json_err} | {json_err:?}").contains("NOT_JSON_RAW_SECRET_BODY"));

    let ok_req = ChatCompletionRequest::new("ok", vec![ChatMessage::user("hi")]);
    let resp = client.complete(&ok_req, None).await.unwrap();
    assert_eq!(resp.stripped_json_text(), Some("{\"ok\":true}"));
}

#[tokio::test(start_paused = true)]
async fn errors_redact_upstream_bodies_enforce_stream_timeouts_and_never_implicitly_retry() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_route = Arc::clone(&hits);

    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let hits = Arc::clone(&hits_route);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let resp: Response = match body["model"].as_str().unwrap_or("") {
                    "transient-503" => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "INTERNAL_UPSTREAM_SECRET_503_DO_NOT_ECHO",
                    )
                        .into_response(),
                    "idle-stream" => {
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                                )))
                                .await;
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        });
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(ReceiverStream(rx)),
                        )
                            .into_response()
                    }
                    _ => (StatusCode::NOT_FOUND, "not found").into_response(),
                };
                resp
            }
        }),
    );

    let transport = svrkit_testing::http_client_from_router(
        HttpClientConfig::default()
            .with_first_byte_timeout(Duration::from_secs(2))
            .with_chunk_idle_timeout(Duration::from_secs(2))
            .with_total_wall_timeout(Duration::from_secs(4)),
        router,
    );

    let client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-no-retry"),
        transport,
    )
    .unwrap();

    // 503 is classified as HttpStatus without leaking body and without implicit retries.
    let err_503 = client
        .complete(
            &ChatCompletionRequest::new("transient-503", vec![ChatMessage::user("hi")]),
            None,
        )
        .await
        .expect_err("503 must fail");
    assert_eq!(
        err_503,
        LlmError::Transport(TransportError::HttpStatus { status: 503 })
    );
    assert!(
        !format!("{err_503} | {err_503:?}").contains("INTERNAL_UPSTREAM_SECRET_503_DO_NOT_ECHO")
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "client must never implicitly retry transient HTTP statuses"
    );

    // Streaming chunk idle timeout triggers deterministically and never retries.
    let mut stream = client
        .stream_complete(
            &ChatCompletionRequest::new("idle-stream", vec![ChatMessage::user("hi")]),
            None,
        )
        .await
        .unwrap();
    let first = stream.next_event().await.unwrap().unwrap();
    assert!(matches!(first, StreamEvent::Delta(d) if d.text == "hi"));
    let idle_err = stream
        .next_event()
        .await
        .expect_err("stalled stream must hit chunk idle timeout");
    assert_eq!(
        idle_err,
        LlmError::Transport(TransportError::ChunkIdleTimeout {
            timeout: Duration::from_secs(2)
        })
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

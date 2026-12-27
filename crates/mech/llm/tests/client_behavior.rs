#![cfg(feature = "http-client")]
//! Behavioral integration tests for `svrkit-llm` covering unified `LlmClient` construction,
//! multi-protocol completion & stateful SSE streaming (OpenAI Chat, OpenAI Responses, Google
//! Gemini / Vertex AI, Anthropic Claude, and custom codecs), split streaming budgets, dual
//! bulkheads, pre-first-token vs mid-stream retry, dynamic `TokenProvider` refresh + 401
//! invalidation, cancellation safety, and secret redaction.

use std::collections::HashMap;
use std::fmt::Debug;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::Query;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use bytes::Bytes;
use serde_json::{Value, json};
use svrkit_core::{EpochMs, SecretString};
use svrkit_http_client::{FetchedToken, HttpBaseUrlError, HttpClientConfig, TransportError};
use svrkit_llm::{
    ChatCompletionRequest, ChatCompletionResponse, ChatMessage, DEFAULT_CHUNK_IDLE_TIMEOUT,
    DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_STREAM_DURATION,
    DynamicTokenProvider, FinishReason, LlmClient, LlmClientConfig, LlmError, LlmEventStream,
    LlmProvider, LlmRetryPolicy, LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest,
    ProtocolError, ProviderAuthScheme, SseDataFrame, StreamDelta, StreamEvent, TokenProviderError,
    ToolCall, ToolCallAccumulator, resolve_gemini_generate_content_url,
    resolve_openai_chat_completions_url, strip_json_fence,
};
use svrkit_runtime::EpochClock;
use svrkit_runtime::cancel::CancellationToken;
use tokio::sync::mpsc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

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
fn client_construction_trait_contracts_defaults_and_secret_redaction() -> TestResult {
    assert_client_traits::<LlmClient>();
    assert_error_traits::<LlmError>();
    assert_error_traits::<ProtocolError>();
    assert_stream_traits::<LlmEventStream>();

    assert_eq!(DEFAULT_FIRST_BYTE_TIMEOUT, Duration::from_secs(30));
    assert_eq!(DEFAULT_CHUNK_IDLE_TIMEOUT, Duration::from_secs(45));
    assert_eq!(DEFAULT_MAX_STREAM_DURATION, Some(Duration::from_secs(600)));
    assert_eq!(DEFAULT_MAX_RESPONSE_BYTES, 4 * 1024 * 1024);

    let url = resolve_openai_chat_completions_url("https://api.example.com/v1")?;
    assert_eq!(url.as_str(), "https://api.example.com/v1/chat/completions");
    assert_eq!(strip_json_fence("```json\n{}\n```"), "{}");

    let openai = LlmClient::new(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-contract-secret"),
    )?
    .with_sync_timeout(Duration::from_secs(5))
    .with_first_byte_timeout(Duration::from_secs(2))
    .with_chunk_idle_timeout(Duration::from_secs(3))
    .with_max_stream_duration(None)
    .with_max_response_bytes(1024)?;
    assert_eq!(openai.provider(), LlmProvider::OpenAiChat);
    assert_eq!(
        openai.endpoint_url(),
        "https://api.example.com/v1/chat/completions"
    );
    assert!(!format!("{openai:?}").contains("sk-contract-secret"));

    let responses = LlmClient::new(
        LlmProvider::OpenAiResponses,
        "https://api.openai.com/v1",
        SecretString::from_str_value("sk-resp-secret"),
    )?;
    assert_eq!(responses.provider(), LlmProvider::OpenAiResponses);
    assert_eq!(
        responses.endpoint_url(),
        "https://api.openai.com/v1/responses"
    );
    assert!(!format!("{responses:?}").contains("sk-resp-secret"));

    let anthropic = LlmClient::new(
        LlmProvider::Anthropic,
        "https://api.anthropic.com",
        SecretString::from_str_value("sk-ant-secret"),
    )?;
    assert_eq!(anthropic.provider(), LlmProvider::Anthropic);
    assert_eq!(
        anthropic.endpoint_url(),
        "https://api.anthropic.com/v1/messages"
    );
    assert!(!format!("{anthropic:?}").contains("sk-ant-secret"));

    let gemini = LlmClient::new(
        LlmProvider::Gemini,
        "https://generativelanguage.googleapis.com",
        SecretString::from_str_value("AIza-contract-secret"),
    )?;
    assert_eq!(gemini.provider(), LlmProvider::Gemini);
    assert!(!format!("{gemini:?}").contains("AIza-contract-secret"));

    let secret = "embedded-secret-pass";
    let bad_url_err = match LlmClient::new(
        LlmProvider::OpenAiChat,
        format!("https://user:{secret}@api.example.com/v1"),
        SecretString::from_str_value("sk-unused"),
    ) {
        Ok(_) => return Err("userinfo must be rejected".into()),
        Err(err) => err,
    };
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
    Ok(())
}

#[tokio::test]
async fn complete_surfaces_structured_cancellation_and_protocol_errors() -> TestResult {
    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            match body.get("model").and_then(Value::as_str).unwrap_or("") {
                "empty" => Json(json!({ "choices": [] })).into_response(),
                "invalid-json" => (StatusCode::OK, "NOT_JSON_RAW_SECRET_BODY").into_response(),
                "filtered" => Json(json!({
                    "choices": [{
                        "finish_reason": "content_filter",
                        "message": { "role": "assistant", "content": null }
                    }]
                }))
                .into_response(),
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
    )?;

    let empty_req = ChatCompletionRequest::new("empty", vec![ChatMessage::user("hi")]);
    let token = CancellationToken::new();
    token.cancel();
    let cancel_err = match client.complete(&empty_req, Some(token)).await {
        Ok(_) => return Err("pre-cancelled token must abort".into()),
        Err(err) => err,
    };
    assert!(cancel_err.is_cancelled());
    assert_eq!(cancel_err, LlmError::Transport(TransportError::Cancelled));

    let proto_err = match client.complete(&empty_req, None).await {
        Ok(_) => return Err("empty choices must surface ProtocolError".into()),
        Err(err) => err,
    };
    assert_eq!(proto_err, LlmError::Protocol(ProtocolError::EmptyResponse));

    let bad_json_req = ChatCompletionRequest::new("invalid-json", vec![ChatMessage::user("hi")]);
    let json_err = match client.complete(&bad_json_req, None).await {
        Ok(_) => return Err("invalid JSON must surface ProtocolError".into()),
        Err(err) => err,
    };
    assert_eq!(json_err, LlmError::Protocol(ProtocolError::InvalidJson));
    assert!(!format!("{json_err} | {json_err:?}").contains("NOT_JSON_RAW_SECRET_BODY"));

    // Content-filtered empty response returns Ok with FinishReason::ContentFilter
    let filtered = client
        .complete(
            &ChatCompletionRequest::new("filtered", vec![ChatMessage::user("hi")]),
            None,
        )
        .await?;
    assert_eq!(filtered.text(), None);
    assert_eq!(filtered.finish_reason(), Some(&FinishReason::ContentFilter));

    let ok_req = ChatCompletionRequest::new("ok", vec![ChatMessage::user("hi")]);
    let resp = client.complete(&ok_req, None).await?;
    assert_eq!(resp.stripped_json_text(), Some("{\"ok\":true}"));
    Ok(())
}

#[tokio::test]
async fn all_four_providers_stream_statefully_over_in_memory_transport() -> TestResult {
    let router = axum::Router::new()
        .route(
            "/v1/chat/completions",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(body.get("max_completion_tokens"), Some(&json!(128)));
                assert_eq!(body.get("max_tokens"), None);
                assert_eq!(
                    body.get("stream_options"),
                    Some(&json!({ "include_usage": true }))
                );
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"你好\"}}]}\r\n\r\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"sum\",\"arguments\":\"{\\\"a\\\":2}\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":4,\"total_tokens\":7}}\r\n\r\n",
                    "data: [DONE]\r\n\r\n"
                );
                tokio::spawn(async move {
                    for chunk in sse.as_bytes().chunks(7) {
                        let _ = tx.send(Ok(Bytes::copy_from_slice(chunk))).await;
                    }
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
            }),
        )
        .route(
            "/v1/responses",
            post(|Json(body): Json<Value>| async move {
                assert_eq!(body.get("stream"), Some(&json!(true)));
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                let sse = concat!(
                    "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"resp-ok\"}\n\n",
                    "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_r1\",\"name\":\"calc\"}}\n\n",
                    "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":1,\"delta\":\"{\\\"n\\\":5}\"}\n\n",
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":6,\"total_tokens\":16}}}\n\n"
                );
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from_static(sse.as_bytes()))).await;
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
            }),
        )
        .route(
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
            post(
                |Query(params): Query<HashMap<String, String>>, Json(body): Json<Value>| async move {
                    assert_eq!(params.get("alt").map(String::as_str), Some("sse"));
                    // Verify consecutive tool results were grouped into one user turn
                    if let Some(contents) = body.get("contents").and_then(Value::as_array) {
                        assert_eq!(contents.len(), 3);
                        let last_parts = contents
                            .get(2)
                            .and_then(|c| c.get("parts"))
                            .and_then(Value::as_array);
                        assert_eq!(last_parts.map(Vec::len), Some(2));
                    }
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let frame1 = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"id\":\"g1\",\"name\":\"fn1\",\"args\":{\"x\":1}}}]}}]}\n\n";
                        let frame2 = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"id\":\"g2\",\"name\":\"fn2\",\"args\":{\"y\":2}}}]},\"finishReason\":\"STOP\"}]}\n\n";
                        let _ = tx.send(Ok(Bytes::from_static(frame1.as_bytes()))).await;
                        let _ = tx.send(Ok(Bytes::from_static(frame2.as_bytes()))).await;
                    });
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        Body::from_stream(ReceiverStream(rx)),
                    )
                },
            ),
        )
        .route(
            "/v1/messages",
            post(|headers: HeaderMap, Json(body): Json<Value>| async move {
                assert_eq!(
                    headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                    Some("sk-ant-test")
                );
                assert_eq!(
                    headers.get("anthropic-version").and_then(|v| v.to_str().ok()),
                    Some("2023-06-01")
                );
                assert_eq!(body.get("stream"), Some(&json!(true)));
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                let sse = concat!(
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":12}}}\n\n",
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"claude-hi\"}}\n\n",
                    "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                    "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"ping\"}}\n\n",
                    "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"ok\\\":true}\"}}\n\n",
                    "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":8}}\n\n",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
                );
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from_static(sse.as_bytes()))).await;
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
            }),
        );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);

    // 1. OpenAI Chat
    let oa_client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.openai.com/v1",
        SecretString::from_str_value("sk-oa"),
        transport.clone(),
    )?;
    let oa_req =
        ChatCompletionRequest::new("gpt-5", vec![ChatMessage::user("hi")]).with_max_tokens(128);
    let mut oa_stream = oa_client.stream_complete(&oa_req, None).await?;
    let mut oa_text = String::new();
    let mut oa_acc = ToolCallAccumulator::new();
    while let Some(ev) = oa_stream.next_event().await? {
        if let StreamEvent::Delta(d) = ev {
            oa_text.push_str(d.text());
            for tc in d.tool_calls() {
                oa_acc.push(tc.clone())?;
            }
        }
    }
    assert_eq!(oa_text, "你好");
    assert_eq!(oa_acc.finish()?.len(), 1);

    // 2. OpenAI Responses
    let resp_client = LlmClient::with_transport(
        LlmProvider::OpenAiResponses,
        "https://api.openai.com/v1",
        SecretString::from_str_value("sk-resp"),
        transport.clone(),
    )?;
    let mut resp_stream = resp_client
        .stream_complete(
            &ChatCompletionRequest::new("gpt-5", vec![ChatMessage::user("calc")]),
            None,
        )
        .await?;
    let mut r_text = String::new();
    let mut r_acc = ToolCallAccumulator::new();
    let mut r_done = false;
    while let Some(ev) = resp_stream.next_event().await? {
        match ev {
            StreamEvent::Delta(d) => {
                r_text.push_str(d.text());
                for tc in d.tool_calls() {
                    r_acc.push(tc.clone())?;
                }
            }
            StreamEvent::Done => r_done = true,
        }
    }
    assert_eq!(r_text, "resp-ok");
    assert!(r_done);
    let r_calls = r_acc.finish()?;
    assert_eq!(r_calls.first().map(ToolCall::name), Some("calc"));

    // 3. Gemini (grouped tool results + monotonic multi-frame tool indices)
    let gem_client = LlmClient::with_transport(
        LlmProvider::Gemini,
        "https://generativelanguage.googleapis.com",
        SecretString::from_str_value("gk-test"),
        transport.clone(),
    )?;
    let gem_req = ChatCompletionRequest::new(
        "gemini-2.5-flash",
        vec![
            ChatMessage::user("run two tools"),
            ChatMessage::assistant_tool_calls(
                "",
                vec![
                    ToolCall::new("fn1", json!({})).with_id("g1"),
                    ToolCall::new("fn2", json!({})).with_id("g2"),
                ],
            ),
            ChatMessage::tool_result("g1", "fn1", "1"),
            ChatMessage::tool_result("g2", "fn2", "2"),
        ],
    );
    let mut gem_stream = gem_client.stream_complete(&gem_req, None).await?;
    let mut gem_indices = Vec::new();
    let mut gem_acc = ToolCallAccumulator::new();
    while let Some(ev) = gem_stream.next_event().await? {
        if let StreamEvent::Delta(d) = ev {
            for tc in d.tool_calls() {
                gem_indices.push(tc.index());
                gem_acc.push(tc.clone())?;
            }
        }
    }
    assert_eq!(gem_indices, vec![0, 1]);
    assert_eq!(gem_acc.finish()?.len(), 2);

    // 4. Anthropic Messages
    let ant_client = LlmClient::with_transport(
        LlmProvider::Anthropic,
        "https://api.anthropic.com",
        SecretString::from_str_value("sk-ant-test"),
        transport,
    )?;
    let mut ant_stream = ant_client
        .stream_complete(
            &ChatCompletionRequest::new("claude-sonnet-4-20250514", vec![ChatMessage::user("hi")]),
            None,
        )
        .await?;
    let mut a_text = String::new();
    let mut a_acc = ToolCallAccumulator::new();
    let mut a_usage = None;
    let mut a_done = false;
    while let Some(ev) = ant_stream.next_event().await? {
        match ev {
            StreamEvent::Delta(d) => {
                a_text.push_str(d.text());
                for tc in d.tool_calls() {
                    a_acc.push(tc.clone())?;
                }
                if let Some(u) = d.usage() {
                    a_usage = Some(u.clone());
                }
            }
            StreamEvent::Done => a_done = true,
        }
    }
    assert_eq!(a_text, "claude-hi");
    assert!(a_done);
    assert_eq!(a_usage.and_then(|u| u.total_tokens()), Some(20));
    let a_calls = a_acc.finish()?;
    assert_eq!(
        a_calls.first().map(ToolCall::arguments),
        Some(&json!({"ok": true}))
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn errors_redact_bodies_enforce_idle_timeout_and_never_implicitly_retry_by_default()
-> TestResult {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_route = Arc::clone(&hits);

    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let hits = Arc::clone(&hits_route);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                let resp: Response = match body.get("model").and_then(Value::as_str).unwrap_or("") {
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
    )?;

    let err_503 = match client
        .complete(
            &ChatCompletionRequest::new("transient-503", vec![ChatMessage::user("hi")]),
            None,
        )
        .await
    {
        Ok(_) => return Err("503 must fail".into()),
        Err(err) => err,
    };
    assert_eq!(
        err_503,
        LlmError::Transport(TransportError::HttpStatus { status: 503 })
    );
    assert!(
        !format!("{err_503} | {err_503:?}").contains("INTERNAL_UPSTREAM_SECRET_503_DO_NOT_ECHO")
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let mut stream = client
        .stream_complete(
            &ChatCompletionRequest::new("idle-stream", vec![ChatMessage::user("hi")]),
            None,
        )
        .await?;
    let first = stream.next_event().await?.ok_or("expected initial delta")?;
    assert!(matches!(first, StreamEvent::Delta(d) if d.text() == "hi"));
    let idle_err = match stream.next_event().await {
        Ok(_) => return Err("stalled stream must hit chunk idle timeout".into()),
        Err(err) => err,
    };
    assert_eq!(
        idle_err,
        LlmError::Transport(TransportError::ChunkIdleTimeout {
            timeout: Duration::from_secs(2)
        })
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn bounded_retry_recovers_before_first_token_but_never_retries_mid_stream() -> TestResult {
    let pre_hits = Arc::new(AtomicUsize::new(0));
    let mid_hits = Arc::new(AtomicUsize::new(0));
    let pre_route = Arc::clone(&pre_hits);
    let mid_route = Arc::clone(&mid_hits);

    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let pre_hits = Arc::clone(&pre_route);
            let mid_hits = Arc::clone(&mid_route);
            async move {
                match body.get("model").and_then(Value::as_str).unwrap_or("") {
                    "flaky-pre-token" => {
                        let attempt = pre_hits.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            return (StatusCode::SERVICE_UNAVAILABLE, "overloaded").into_response();
                        }
                        if attempt == 1 {
                            // Opens 200 stream then stalls before yielding any token -> triggers chunk idle timeout pre-first-token!
                            let (_tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(1);
                            let (hold_tx, hold_rx) =
                                mpsc::channel::<Result<Bytes, std::io::Error>>(1);
                            drop(rx);
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                                drop(hold_tx);
                            });
                            return (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/event-stream")],
                                Body::from_stream(ReceiverStream(hold_rx)),
                            )
                                .into_response();
                        }
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"data: {\"choices\":[{\"delta\":{\"content\":\"recovered\"}}]}\n\ndata: [DONE]\n\n",
                                )))
                                .await;
                        });
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/event-stream")],
                            Body::from_stream(ReceiverStream(rx)),
                        )
                            .into_response()
                    }
                    "flaky-mid-stream" => {
                        mid_hits.fetch_add(1, Ordering::SeqCst);
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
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
                    _ => (StatusCode::NOT_FOUND, "missing").into_response(),
                }
            }
        }),
    );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
    let client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-retry"),
        transport,
    )?
    .with_first_byte_timeout(Duration::from_secs(2))
    .with_chunk_idle_timeout(Duration::from_secs(1))
    .with_max_stream_duration(None)
    .with_retry_policy(LlmRetryPolicy::bounded(
        3,
        Duration::from_millis(10),
        Duration::from_millis(50),
    ));

    // Pre-first-token transient 503 + pre-first-token idle timeout both retry cleanly and succeed!
    let mut stream = client
        .stream_complete(
            &ChatCompletionRequest::new("flaky-pre-token", vec![ChatMessage::user("go")]),
            None,
        )
        .await?;
    let ev = stream
        .next_event()
        .await?
        .ok_or("expected recovered delta")?;
    assert!(matches!(ev, StreamEvent::Delta(d) if d.text() == "recovered"));
    assert_eq!(pre_hits.load(Ordering::SeqCst), 3);

    // Mid-stream stall AFTER partial token was emitted MUST NEVER retry!
    let mut mid_stream = client
        .stream_complete(
            &ChatCompletionRequest::new("flaky-mid-stream", vec![ChatMessage::user("go")]),
            None,
        )
        .await?;
    let partial = mid_stream
        .next_event()
        .await?
        .ok_or("expected partial delta")?;
    assert!(matches!(partial, StreamEvent::Delta(d) if d.text() == "partial"));
    let err = match mid_stream.next_event().await {
        Ok(_) => return Err("expected mid-stream idle timeout".into()),
        Err(err) => err,
    };
    assert!(matches!(
        err,
        LlmError::Transport(TransportError::ChunkIdleTimeout { .. })
    ));
    assert_eq!(
        mid_hits.load(Ordering::SeqCst),
        1,
        "mid-stream failure after first token must never retry"
    );
    Ok(())
}

#[tokio::test]
async fn dual_bulkheads_isolate_sync_from_stream_and_release_permits_on_drop() -> TestResult {
    let router = axum::Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            if body.get("stream") == Some(&json!(true)) {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(2);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"data: {\"choices\":[{\"delta\":{\"content\":\"live\"}}]}\n\n",
                        )))
                        .await;
                    std::future::pending::<()>().await;
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
                    .into_response()
            } else {
                Json(json!({ "choices": [{ "message": { "content": "sync-ok" } }] }))
                    .into_response()
            }
        }),
    );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
    let client = LlmClient::with_transport(
        LlmProvider::OpenAiChat,
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-bulk"),
        transport,
    )?
    .with_client_config(
        LlmClientConfig::new()
            .with_sync_max_in_flight(2)
            .with_stream_max_in_flight(1),
    )?;

    assert_eq!(client.available_sync_permits(), 2);
    assert_eq!(client.available_stream_permits(), 1);

    let req = ChatCompletionRequest::new("gpt-5", vec![ChatMessage::user("hi")]);
    let stream = client.stream_complete(&req, None).await?;
    // Stream bulkhead is now saturated (0), while sync bulkhead still has 2 permits!
    assert_eq!(client.available_stream_permits(), 0);
    assert_eq!(client.available_sync_permits(), 2);

    // Sync complete succeeds immediately despite stream bulkhead being saturated!
    let sync_resp = client.complete(&req, None).await?;
    assert_eq!(sync_resp.text(), Some("sync-ok"));
    assert_eq!(client.available_sync_permits(), 2);

    // Dropping the stream immediately returns the RAII stream permit!
    drop(stream);
    assert_eq!(client.available_stream_permits(), 1);
    Ok(())
}

#[tokio::test]
async fn dynamic_token_provider_refreshes_on_expiry_and_401_invalidation() -> TestResult {
    let clock = EpochClock::fixed(EpochMs::from_millis(1_000_000));
    let fetches = Arc::new(AtomicUsize::new(0));
    let fetches_cb = Arc::clone(&fetches);

    let provider = Arc::new(DynamicTokenProvider::new(
        clock.clone(),
        Duration::from_secs(30),
        move || {
            let fetches = Arc::clone(&fetches_cb);
            async move {
                let n = fetches.fetch_add(1, Ordering::SeqCst);
                Ok::<_, TokenProviderError>(FetchedToken::new(
                    SecretString::from_str_value(format!("ya29-tok-{n}")),
                    Duration::from_secs(120),
                ))
            }
        },
    ));

    let router = axum::Router::new().route(
        "/v1/projects/p/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent",
        post(|headers: HeaderMap| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth == "Bearer ya29-tok-1" {
                return (StatusCode::UNAUTHORIZED, "revoked").into_response();
            }
            Json(json!({
                "candidates": [{
                    "finishReason": "STOP",
                    "content": { "parts": [{ "text": auth }] }
                }]
            }))
            .into_response()
        }),
    );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
    let client = LlmClient::with_transport(
        LlmProvider::VertexGemini,
        "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1",
        SecretString::from_str_value("unused"),
        transport,
    )?
    .with_token_provider(provider)
    .with_retry_policy(LlmRetryPolicy::disabled().with_retry_on_unauthorized(true));

    let req = ChatCompletionRequest::new("gemini-2.5-pro", vec![ChatMessage::user("hi")]);
    let r1 = client.complete(&req, None).await?;
    assert_eq!(r1.text(), Some("Bearer ya29-tok-0"));
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Advance past refresh margin (120s - 30s = 90s): fetches tok-1, upstream returns 401 ->
    // invalidates tok-1 -> retries once and gets tok-2!
    clock.advance(Duration::from_secs(95));
    let r2 = client.complete(&req, None).await?;
    assert_eq!(r2.text(), Some("Bearer ya29-tok-2"));
    assert_eq!(fetches.load(Ordering::SeqCst), 3);
    Ok(())
}

#[tokio::test]
async fn custom_pluggable_wire_codec_and_stateful_decoder_work_end_to_end() -> TestResult {
    #[derive(Debug)]
    struct EchoDecoder;

    impl LlmStreamDecoder for EchoDecoder {
        fn decode_frame(
            &mut self,
            frame: &SseDataFrame,
            out: &mut Vec<StreamEvent>,
        ) -> Result<(), ProtocolError> {
            match frame {
                SseDataFrame::Done => out.push(StreamEvent::Done),
                SseDataFrame::Event { data, .. } => {
                    out.push(StreamEvent::Delta(StreamDelta::new().with_text(data)));
                }
            }
            Ok(())
        }
    }

    #[derive(Debug)]
    struct EchoCodec;

    impl LlmWireCodec for EchoCodec {
        fn provider_name(&self) -> &'static str {
            "echo_custom"
        }

        fn prepare_request(
            &self,
            base_url: &svrkit_http_client::HttpBaseUrl,
            request: &ChatCompletionRequest,
            _stream: bool,
        ) -> Result<PreparedProviderRequest, ProtocolError> {
            Ok(PreparedProviderRequest::new(
                base_url.join_path("/v1/custom")?,
                ProviderAuthScheme::SecretHeader("x-api-key"),
                json!({ "model": request.model() }),
            )
            .with_extra_header("x-custom-version", "2026-01"))
        }

        fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
            let v: Value =
                serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;
            Ok(ChatCompletionResponse::new()
                .with_text(
                    v.get("reply")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                )
                .with_finish_reason(Some(FinishReason::Stop)))
        }

        fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder> {
            Box::new(EchoDecoder)
        }
    }

    let router = axum::Router::new().route(
        "/v1/custom",
        post(|headers: HeaderMap, Json(body): Json<Value>| async move {
            assert_eq!(
                headers.get("x-api-key").and_then(|v| v.to_str().ok()),
                Some("custom-secret")
            );
            assert_eq!(
                headers
                    .get("x-custom-version")
                    .and_then(|v| v.to_str().ok()),
                Some("2026-01")
            );
            Json(json!({ "reply": format!("echo:{}", body.get("model").and_then(Value::as_str).unwrap_or("")) }))
        }),
    );

    let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
    let client = LlmClient::with_codec(
        Arc::new(EchoCodec),
        "https://custom.example.com",
        SecretString::from_str_value("custom-secret"),
        transport,
    )?;

    assert_eq!(client.provider(), LlmProvider::Custom);
    assert_eq!(client.provider_name(), "echo_custom");

    let resp = client
        .complete(
            &ChatCompletionRequest::new("custom-1", vec![ChatMessage::user("hi")]),
            None,
        )
        .await?;
    assert_eq!(resp.text(), Some("echo:custom-1"));
    Ok(())
}

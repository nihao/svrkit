//! Provider-agnostic async [`LlmClient`] and incremental [`LlmEventStream`] backed by
//! [`svrkit_http_client::HttpClient`] and pluggable [`LlmWireCodec`] implementations.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use svrkit_core::SecretString;
use svrkit_http_client::{
    HttpBaseUrl, HttpClient, HttpClientConfig, RequestOptions, StreamResponse, TransportError,
};
use svrkit_runtime::cancel::CancellationToken;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, LlmProvider, ProtocolError, StreamEvent,
};
use crate::codec::{
    GeminiCodec, LlmWireCodec, OpenAiChatCodec, PreparedProviderRequest, ProviderAuthScheme,
};
use crate::sse::{SseDataDecoder, SseDataFrame};

/// Default per-request timeout for LLM completions (`12s`).
pub const DEFAULT_LLM_TIMEOUT: Duration = Duration::from_secs(12);
/// Default maximum response body size (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Unified error type returned by [`LlmClient`] and [`LlmEventStream`].
///
/// Preserves explicit cancellation, timeout, size-limit, and HTTP status classification via
/// [`TransportError`] alongside pure protocol/SSE errors via [`ProtocolError`], without leaking
/// secrets, sensitive URLs, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LlmError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

impl From<LlmError> for svrkit_core::ApplicationError {
    fn from(err: LlmError) -> Self {
        match err {
            LlmError::Transport(err) => Self::from(err),
            LlmError::Protocol(err) => Self::from(err),
        }
    }
}

impl LlmError {
    /// Returns `true` when the call was preempted by a [`CancellationToken`].
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Transport(TransportError::Cancelled))
    }
}

fn builtin_codec(provider: LlmProvider) -> Result<Arc<dyn LlmWireCodec>, LlmError> {
    match provider {
        LlmProvider::OpenAiChat => Ok(Arc::new(OpenAiChatCodec::new())),
        LlmProvider::Gemini => Ok(Arc::new(GeminiCodec::ai_studio())),
        LlmProvider::VertexGemini => Ok(Arc::new(GeminiCodec::vertex_ai())),
        LlmProvider::Custom => Err(LlmError::Protocol(ProtocolError::MissingField(
            "custom LlmWireCodec (use LlmClient::with_codec)",
        ))),
    }
}

/// Async multi-protocol LLM client powered by [`HttpClient`] and any [`LlmWireCodec`].
///
/// Built-in codecs cover OpenAI Chat Completions, Google AI Studio Gemini, and Vertex AI Gemini;
/// additional providers can be plugged in via [`Self::with_codec`] without modifying `svrkit-llm`.
///
/// Never performs implicit retries; callers decide retry policy based on [`LlmError`].
#[derive(Clone)]
pub struct LlmClient {
    transport: HttpClient,
    codec: Arc<dyn LlmWireCodec>,
    base_url: HttpBaseUrl,
    endpoint_url: HttpBaseUrl,
    api_key: SecretString,
    timeout: Duration,
    first_byte_timeout: Option<Duration>,
    chunk_idle_timeout: Option<Duration>,
    max_response_bytes: usize,
}

impl fmt::Debug for LlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmClient")
            .field("provider", &self.codec.provider_name())
            .field("base_url", &self.base_url)
            .field("endpoint_url", &self.endpoint_url)
            .field("api_key", &self.api_key)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("transport", &self.transport)
            .finish()
    }
}

impl LlmClient {
    /// Constructs an [`LlmClient`] for a built-in [`LlmProvider`] targeting `base_url` with
    /// `api_key`, backed by a local `rustls` (`ring` + `webpki-roots`) [`HttpClient`].
    ///
    /// - [`LlmProvider::OpenAiChat`]: resolves `/chat/completions` and sends `Authorization: Bearer`.
    /// - [`LlmProvider::Gemini`]: resolves AI Studio / Vertex Gemini action URLs and sends `x-goog-api-key`.
    /// - [`LlmProvider::VertexGemini`]: resolves Vertex AI Gemini action URLs and sends `Authorization: Bearer`.
    pub fn new(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
    ) -> Result<Self, LlmError> {
        let codec = builtin_codec(provider)?;
        let transport = HttpClient::new(
            HttpClientConfig::default()
                .with_first_byte_timeout(DEFAULT_LLM_TIMEOUT)
                .with_total_wall_timeout(DEFAULT_LLM_TIMEOUT)
                .with_max_response_bytes(DEFAULT_MAX_RESPONSE_BYTES),
        )?;
        Self::with_codec(codec, base_url, api_key, transport)
    }

    /// Constructs an [`LlmClient`] with a built-in [`LlmProvider`] and custom [`HttpClient`]
    /// (such as `svrkit_testing::http_client_from_router` in tests).
    pub fn with_transport(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
        transport: HttpClient,
    ) -> Result<Self, LlmError> {
        let codec = builtin_codec(provider)?;
        Self::with_codec(codec, base_url, api_key, transport)
    }

    /// Constructs an [`LlmClient`] driven by an arbitrary [`LlmWireCodec`] implementation.
    pub fn with_codec(
        codec: Arc<dyn LlmWireCodec>,
        base_url: impl AsRef<str>,
        api_key: SecretString,
        transport: HttpClient,
    ) -> Result<Self, LlmError> {
        let clean_base =
            HttpBaseUrl::parse(base_url.as_ref().trim()).map_err(ProtocolError::from)?;
        let endpoint_url = codec.resolve_client_endpoint(&clean_base)?;
        let cfg = transport.config().clone();
        Ok(Self {
            transport,
            codec,
            base_url: clean_base,
            endpoint_url,
            api_key,
            timeout: cfg.total_wall_timeout(),
            first_byte_timeout: Some(cfg.first_byte_timeout()),
            chunk_idle_timeout: Some(cfg.chunk_idle_timeout()),
            max_response_bytes: cfg.max_response_bytes(),
        })
    }

    /// Overrides the default per-request wall timeout (and first-byte timeout unless set separately).
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.first_byte_timeout = Some(timeout);
        self
    }

    /// Overrides the first-byte timeout independently of the total wall timeout.
    #[must_use]
    pub const fn with_first_byte_timeout(mut self, timeout: Duration) -> Self {
        self.first_byte_timeout = Some(timeout);
        self
    }

    /// Overrides the idle timeout between consecutive SSE chunks.
    #[must_use]
    pub const fn with_chunk_idle_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_idle_timeout = Some(timeout);
        self
    }

    /// Overrides the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the configured wire protocol provider tag.
    #[must_use]
    pub fn provider(&self) -> LlmProvider {
        self.codec.provider_kind()
    }

    /// Returns the active wire codec's stable diagnostic name.
    #[must_use]
    pub fn provider_name(&self) -> &'static str {
        self.codec.provider_name()
    }

    /// Returns a reference to the underlying [`HttpClient`].
    #[must_use]
    pub const fn transport(&self) -> &HttpClient {
        &self.transport
    }

    /// Returns the normalized base URL.
    #[must_use]
    pub const fn base_url(&self) -> &HttpBaseUrl {
        &self.base_url
    }

    /// Returns the resolved static endpoint URL (or base URL for per-model codecs like Gemini).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Executes a non-streaming structured completion using the configured [`LlmWireCodec`].
    pub async fn complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<ChatCompletionResponse, LlmError> {
        let prepared = self.codec.prepare_request(&self.base_url, request, false)?;
        let opts = self.request_options(&prepared, cancel, false);
        let raw = self
            .transport
            .post_json_text(&prepared.url, &prepared.body, &opts)
            .await?;
        Ok(self.codec.decode_response(&raw)?)
    }

    /// Opens a truly incremental SSE completion stream using the configured [`LlmWireCodec`].
    pub async fn stream_complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<LlmEventStream, LlmError> {
        let prepared = self.codec.prepare_request(&self.base_url, request, true)?;
        let opts = self.request_options(&prepared, cancel, true);
        let stream = self
            .transport
            .post_json_stream(&prepared.url, &prepared.body, &opts)
            .await?;

        Ok(LlmEventStream {
            codec: Arc::clone(&self.codec),
            stream,
            decoder: SseDataDecoder::new(),
            pending: VecDeque::new(),
            next_tool_idx: 0,
            eof: false,
        })
    }

    fn request_options(
        &self,
        prepared: &PreparedProviderRequest,
        cancel: Option<CancellationToken>,
        stream: bool,
    ) -> RequestOptions {
        let mut opts = RequestOptions::new()
            .with_total_wall_timeout(self.timeout)
            .with_max_response_bytes(self.max_response_bytes);

        if let Some(fb) = self.first_byte_timeout {
            opts = opts.with_first_byte_timeout(fb);
        }
        if let Some(idle) = self.chunk_idle_timeout {
            opts = opts.with_chunk_idle_timeout(idle);
        }
        if let Some(token) = cancel {
            opts = opts.with_cancel_token(token);
        }
        if stream {
            opts = opts.with_header("accept", "text/event-stream");
        }
        for (k, v) in &prepared.extra_headers {
            opts = opts.with_header(k.clone(), v.clone());
        }
        for (k, v) in &prepared.query_params {
            opts = opts.with_query_param(k.clone(), v.clone());
        }

        match prepared.auth_scheme {
            ProviderAuthScheme::Bearer => opts.with_bearer_token(self.api_key.clone()),
            ProviderAuthScheme::SecretHeader(name) => {
                opts.with_secret_header(name, self.api_key.clone())
            }
        }
    }
}

/// Incremental SSE event stream returned by [`LlmClient::stream_complete`].
pub struct LlmEventStream {
    codec: Arc<dyn LlmWireCodec>,
    stream: StreamResponse,
    decoder: SseDataDecoder,
    pending: VecDeque<StreamEvent>,
    next_tool_idx: usize,
    eof: bool,
}

impl fmt::Debug for LlmEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmEventStream")
            .field("provider", &self.codec.provider_name())
            .field("stream", &self.stream)
            .field("pending_events", &self.pending.len())
            .field("eof", &self.eof)
            .finish()
    }
}

impl LlmEventStream {
    /// Pulls the next decoded [`StreamEvent`] incrementally from the underlying bounded stream.
    pub async fn next_event(&mut self) -> Result<Option<StreamEvent>, LlmError> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                if matches!(event, StreamEvent::Done) {
                    self.eof = true;
                }
                return Ok(Some(event));
            }
            if self.eof {
                return Ok(None);
            }

            match self.stream.next_chunk().await? {
                Some(chunk) => {
                    let frames = self.decoder.push_bytes(&chunk)?;
                    self.enqueue_frames(frames)?;
                }
                None => {
                    self.eof = true;
                    let frames = self.decoder.finish()?;
                    self.enqueue_frames(frames)?;
                    if self.pending.is_empty() {
                        return Ok(None);
                    }
                }
            }
        }
    }

    fn enqueue_frames(&mut self, frames: Vec<SseDataFrame>) -> Result<(), LlmError> {
        for frame in frames {
            if let Some(event) = self
                .codec
                .decode_sse_frame_stateful(&frame, &mut self.next_tool_idx)?
            {
                self.pending.push_back(event);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::body::Body;
    use axum::extract::Query;
    use axum::http::{HeaderMap, StatusCode, header};
    use axum::routing::post;
    use bytes::Bytes;
    use serde_json::{Value, json};
    use svrkit_http_client::HttpClientConfig;
    use tokio::sync::mpsc;

    use super::*;
    use crate::chat::{ChatMessage, StreamDelta, ToolCallAccumulator};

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

    #[test]
    fn llm_client_builds_without_global_crypto_provider_and_redacts_debug() {
        let client = LlmClient::new(
            LlmProvider::OpenAiChat,
            "https://api.openai.com/v1",
            SecretString::from_str_value("sk-secret-key-xyz"),
        )
        .expect("client builds cleanly without global CryptoProvider::install_default");

        let debug = format!("{client:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sk-secret-key-xyz"));
        assert_eq!(
            client.endpoint_url(),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(client.provider(), LlmProvider::OpenAiChat);

        let gemini = LlmClient::new(
            LlmProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            SecretString::from_str_value("AIza-secret-xyz"),
        )
        .expect("gemini client builds cleanly");
        assert!(!format!("{gemini:?}").contains("AIza-secret-xyz"));
        assert_eq!(
            gemini.endpoint_url(),
            "https://generativelanguage.googleapis.com"
        );

        let vertex = LlmClient::new(
            LlmProvider::VertexGemini,
            "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1",
            SecretString::from_str_value("ya29-secret-token"),
        )
        .expect("vertex client builds cleanly");
        assert_eq!(vertex.provider(), LlmProvider::VertexGemini);
        assert_eq!(vertex.provider_name(), "vertex_gemini");
        assert!(!format!("{vertex:?}").contains("ya29-secret-token"));
    }

    #[tokio::test]
    async fn llm_client_completes_over_streamed_response_with_bearer_header() {
        let seen_auth = Arc::new(Mutex::new(None::<String>));
        let seen_auth_route = Arc::clone(&seen_auth);

        let router = axum::Router::new().route(
            "/v1/chat/completions",
            post(move |headers: HeaderMap| {
                let seen_auth = Arc::clone(&seen_auth_route);
                async move {
                    *seen_auth.lock().expect("lock") = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let body = br#"{"choices":[{"message":{"content":"hello world"}}]}"#;
                        let _ = tx.send(Ok(Bytes::copy_from_slice(&body[..20]))).await;
                        let _ = tx.send(Ok(Bytes::copy_from_slice(&body[20..]))).await;
                    });
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        Body::from_stream(ReceiverStream(rx)),
                    )
                }
            }),
        );

        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-test-token"),
            transport,
        )
        .expect("client");

        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("hi")]);
        let resp = client.complete(&req, None).await.expect("complete");
        assert_eq!(resp.text.as_deref(), Some("hello world"));
        assert_eq!(
            seen_auth.lock().expect("lock").as_deref(),
            Some("Bearer sk-test-token")
        );
    }

    #[tokio::test]
    async fn llm_client_enforces_max_response_bytes_on_streamed_chunks() {
        let router = axum::Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Bytes::from(vec![b'a'; 256]))).await;
                });
                Body::from_stream(ReceiverStream(rx))
            }),
        );

        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-test"),
            transport,
        )
        .expect("client")
        .with_max_response_bytes(64);

        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("hi")]);
        let err = client
            .complete(&req, None)
            .await
            .expect_err("response too large");
        assert_eq!(
            err,
            LlmError::Transport(TransportError::ResponseTooLarge { max_bytes: 64 })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn llm_client_redacts_non_200_error_body_and_enforces_timeout() {
        let secret_body = "UPSTREAM_RAW_SECRET_PAYLOAD_SHOULD_NOT_LEAK_429";
        let err_router = axum::Router::new().route(
            "/v1/chat/completions",
            post(move || async move { (StatusCode::TOO_MANY_REQUESTS, secret_body) }),
        );

        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), err_router);
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-test"),
            transport,
        )
        .expect("client");

        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("hi")]);
        let err = client.complete(&req, None).await.expect_err("429 error");
        assert_eq!(
            err,
            LlmError::Transport(TransportError::HttpStatus { status: 429 })
        );
        let rendered = format!("{err} | {err:?}");
        assert!(!rendered.contains(secret_body));

        let slow_router = axum::Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                "{}"
            }),
        );
        let fast_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), slow_router);
        let fast_client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-test"),
            fast_transport,
        )
        .expect("client")
        .with_timeout(Duration::from_millis(30));

        let timeout_err = fast_client
            .complete(&req, None)
            .await
            .expect_err("must time out");
        assert!(matches!(
            timeout_err,
            LlmError::Transport(
                TransportError::FirstByteTimeout { .. } | TransportError::TotalWallTimeout { .. }
            )
        ));
    }

    #[tokio::test]
    async fn llm_client_multi_protocol_streaming_openai_gemini_and_vertex_in_memory() {
        // OpenAI streaming with split UTF-8 + tool calls + [DONE]
        let openai_router = axum::Router::new().route(
            "/v1/chat/completions",
            post(|headers: HeaderMap| async move {
                assert_eq!(
                    headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok()),
                    Some("Bearer sk-openai")
                );
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
                let sse = concat!(
                    "data: {\"choices\":[{\"delta\":{\"content\":\"你好\"}}]}\r\n\r\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"sum\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\r\n\r\n",
                    "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"2}\"}}]},\"finish_reason\":\"tool_calls\"}]}\r\n\r\n",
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
        );
        let openai_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), openai_router);

        let openai_client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.openai.com/v1",
            SecretString::from_str_value("sk-openai"),
            openai_transport,
        )
        .expect("openai client");

        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("hi")]);
        let mut stream = openai_client
            .stream_complete(&req, None)
            .await
            .expect("openai stream");

        let mut text = String::new();
        let mut acc = ToolCallAccumulator::new();
        let mut saw_done = false;
        while let Some(ev) = stream.next_event().await.expect("event") {
            match ev {
                StreamEvent::Delta(d) => {
                    text.push_str(&d.text);
                    for tc in d.tool_calls {
                        acc.push(tc);
                    }
                }
                StreamEvent::Done => saw_done = true,
            }
        }
        assert_eq!(text, "你好");
        assert!(saw_done);
        let calls = acc.finish().expect("tool calls");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "sum");
        assert_eq!(calls[0].arguments, json!({"a": 2}));

        // Gemini AI Studio + Vertex AI Bearer routing
        let gemini_router = axum::Router::new()
            .route(
                "/v1beta/models/gemini-2.0-flash:generateContent",
                post(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                        Some("gk-test")
                    );
                    Json(json!({
                        "candidates": [{
                            "finishReason": "STOP",
                            "content": { "parts": [{ "text": "```json\n{\"ok\":true}\n```" }] }
                        }]
                    }))
                }),
            )
            .route(
                "/v1beta/models/gemini-2.0-flash:streamGenerateContent",
                post(
                    |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| async move {
                        assert_eq!(
                            headers.get("x-goog-api-key").and_then(|v| v.to_str().ok()),
                            Some("gk-test")
                        );
                        assert_eq!(params.get("alt").map(String::as_str), Some("sse"));
                        let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hel\"}]}}]}\n\n",
                                )))
                                .await;
                            let _ = tx
                                .send(Ok(Bytes::from_static(
                                    b"data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"lo\"}]},\"finishReason\":\"STOP\"}]}\n\n",
                                )))
                                .await;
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
                "/v1/projects/demo/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent",
                post(|headers: HeaderMap| async move {
                    assert_eq!(
                        headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok()),
                        Some("Bearer vertex-oauth-token")
                    );
                    Json(json!({
                        "candidates": [{
                            "finishReason": "STOP",
                            "content": { "parts": [{ "text": "vertex-ok" }] }
                        }]
                    }))
                }),
            );
        let gemini_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), gemini_router);

        let gemini_client = LlmClient::with_transport(
            LlmProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            SecretString::from_str_value("gk-test"),
            gemini_transport.clone(),
        )
        .expect("gemini client");

        let g_req = ChatCompletionRequest::new("gemini-2.0-flash", vec![ChatMessage::user("hi")]);
        let g_resp = gemini_client
            .complete(&g_req, None)
            .await
            .expect("gemini complete");
        assert_eq!(g_resp.stripped_json_text(), Some("{\"ok\":true}"));

        let mut g_stream = gemini_client
            .stream_complete(&g_req, None)
            .await
            .expect("gemini stream");
        let mut g_text = String::new();
        while let Some(ev) = g_stream.next_event().await.expect("gemini event") {
            if let StreamEvent::Delta(d) = ev {
                g_text.push_str(&d.text);
            }
        }
        assert_eq!(g_text, "hello");

        let vertex_client = LlmClient::with_transport(
            LlmProvider::VertexGemini,
            "https://us-central1-aiplatform.googleapis.com/v1/projects/demo/locations/us-central1",
            SecretString::from_str_value("vertex-oauth-token"),
            gemini_transport,
        )
        .expect("vertex client");
        let v_resp = vertex_client
            .complete(
                &ChatCompletionRequest::new("gemini-2.5-pro", vec![ChatMessage::user("hi")]),
                None,
            )
            .await
            .expect("vertex complete");
        assert_eq!(v_resp.text.as_deref(), Some("vertex-ok"));
    }

    #[tokio::test]
    async fn llm_client_supports_custom_pluggable_wire_codec() {
        #[derive(Debug)]
        struct EchoCodec;

        impl LlmWireCodec for EchoCodec {
            fn provider_name(&self) -> &'static str {
                "echo_custom"
            }

            fn prepare_request(
                &self,
                base_url: &HttpBaseUrl,
                request: &ChatCompletionRequest,
                _stream: bool,
            ) -> Result<PreparedProviderRequest, ProtocolError> {
                Ok(PreparedProviderRequest {
                    url: base_url.join_path("/v1/messages")?,
                    query_params: Vec::new(),
                    extra_headers: vec![("x-custom-version".to_owned(), "2026-01".to_owned())],
                    auth_scheme: ProviderAuthScheme::SecretHeader("x-api-key"),
                    body: json!({ "model": request.model }),
                })
            }

            fn decode_response(
                &self,
                raw_json: &str,
            ) -> Result<ChatCompletionResponse, ProtocolError> {
                let v: Value =
                    serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;
                Ok(ChatCompletionResponse {
                    text: v
                        .get("reply")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned),
                    tool_calls: Vec::new(),
                    finish_reason: Some("end_turn".to_owned()),
                    usage: None,
                })
            }

            fn decode_sse_frame(
                &self,
                frame: &SseDataFrame,
            ) -> Result<Option<StreamEvent>, ProtocolError> {
                match frame {
                    SseDataFrame::Done => Ok(Some(StreamEvent::Done)),
                    SseDataFrame::Data(d) => Ok(Some(StreamEvent::Delta(StreamDelta {
                        text: d.clone(),
                        ..StreamDelta::default()
                    }))),
                }
            }
        }

        let router = axum::Router::new().route(
            "/v1/messages",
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
                Json(json!({ "reply": format!("echo:{}", body["model"].as_str().unwrap_or("")) }))
            }),
        );

        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
        let client = LlmClient::with_codec(
            Arc::new(EchoCodec),
            "https://custom.example.com",
            SecretString::from_str_value("custom-secret"),
            transport,
        )
        .expect("custom codec client");

        assert_eq!(client.provider(), LlmProvider::Custom);
        assert_eq!(client.provider_name(), "echo_custom");

        let resp = client
            .complete(
                &ChatCompletionRequest::new("custom-1", vec![ChatMessage::user("hi")]),
                None,
            )
            .await
            .expect("custom complete");
        assert_eq!(resp.text.as_deref(), Some("echo:custom-1"));
    }

    #[tokio::test(start_paused = true)]
    async fn llm_client_stream_complete_preempts_on_cancel_token() {
        let router = axum::Router::new().route(
            "/v1/chat/completions",
            post(|| async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    let _ = tx
                        .send(Ok(Bytes::from_static(
                            b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n",
                        )))
                        .await;
                    std::future::pending::<()>().await;
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
            }),
        );
        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);

        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-secret"),
            transport,
        )
        .expect("client");

        let token = CancellationToken::new();
        let trigger = token.clone();
        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("stream")]);
        let mut stream = client
            .stream_complete(&req, Some(token))
            .await
            .expect("stream");

        let first = stream.next_event().await.expect("first").expect("delta");
        match first {
            StreamEvent::Delta(d) => assert_eq!(d.text, "first"),
            StreamEvent::Done => panic!("expected delta"),
        }

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger.cancel();
        });
        let err = stream
            .next_event()
            .await
            .expect_err("stream must cancel on token");
        assert!(err.is_cancelled());
        assert_eq!(err, LlmError::Transport(TransportError::Cancelled));
    }

    #[tokio::test]
    async fn gemini_multi_frame_streaming_tool_calls_preserve_distinct_indices()
    -> Result<(), Box<dyn std::error::Error>> {
        let router = axum::Router::new().route(
            "/v1beta/models/gemini-2.5-flash:streamGenerateContent",
            post(|| async {
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    let frame1 = concat!(
                        "data: {\"candidates\":[{\"content\":{\"parts\":[",
                        "{\"functionCall\":{\"id\":\"fc-1\",\"name\":\"fn1\",\"args\":{\"x\":1}}}",
                        "]}}]}\n\n"
                    );
                    let frame2 = concat!(
                        "data: {\"candidates\":[{\"content\":{\"parts\":[",
                        "{\"functionCall\":{\"id\":\"fc-2\",\"name\":\"fn2\",\"args\":{\"y\":2}}}",
                        "]},\"finishReason\":\"STOP\"}]}\n\n"
                    );
                    let _ = tx.send(Ok(Bytes::from_static(frame1.as_bytes()))).await;
                    let _ = tx.send(Ok(Bytes::from_static(frame2.as_bytes()))).await;
                });
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(ReceiverStream(rx)),
                )
            }),
        );

        let transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
        let client = LlmClient::with_transport(
            LlmProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            SecretString::from_str_value("gk-test"),
            transport,
        )?;
        let req = ChatCompletionRequest::new("gemini-2.5-flash", vec![ChatMessage::user("run")]);
        let mut stream = client.stream_complete(&req, None).await?;

        let mut acc = ToolCallAccumulator::new();
        let mut observed_indices = Vec::new();
        while let Some(ev) = stream.next_event().await? {
            if let StreamEvent::Delta(delta) = ev {
                for tc in delta.tool_calls {
                    observed_indices.push(tc.index);
                    acc.push(tc);
                }
            }
        }

        assert_eq!(observed_indices, vec![0, 1]);
        let calls = acc.finish()?;
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].id.as_deref(), Some("fc-1"));
        assert_eq!(calls[0].name, "fn1");
        assert_eq!(calls[0].arguments, json!({ "x": 1 }));
        assert_eq!(calls[1].id.as_deref(), Some("fc-2"));
        assert_eq!(calls[1].name, "fn2");
        assert_eq!(calls[1].arguments, json!({ "y": 2 }));
        Ok(())
    }
}

//! Async multi-protocol [`LlmClient`] and incremental [`LlmEventStream`] backed by
//! [`svrkit_http_client::JsonTransport`].

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use svrkit_config::SecretString;
use svrkit_http_client::{
    HttpBaseUrl, JsonTransport, RequestOptions, StreamResponse, TransportConfig, TransportError,
};
use svrkit_runtime::cancel::CancellationToken;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, LlmProvider, ProtocolError, StreamEvent,
};
use crate::gemini::{
    build_gemini_generate_content_request, parse_gemini_generate_content_response,
    parse_gemini_sse_data, resolve_gemini_generate_content_url,
    resolve_gemini_stream_generate_content_url,
};
use crate::openai::{
    build_openai_chat_request, parse_openai_chat_response, parse_openai_sse_data,
    resolve_openai_chat_completions_url,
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

impl LlmError {
    /// Returns `true` when the call was preempted by a [`CancellationToken`].
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Transport(TransportError::Cancelled))
    }
}

/// Async multi-protocol LLM client powered by [`JsonTransport`] supporting OpenAI Chat Completions
/// and Google Gemini `generateContent` / `streamGenerateContent` (non-streaming and incremental SSE).
///
/// Never performs implicit retries; callers decide retry policy based on [`LlmError`].
#[derive(Clone)]
pub struct LlmClient {
    transport: JsonTransport,
    provider: LlmProvider,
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
            .field("provider", &self.provider)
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
    /// Constructs an [`LlmClient`] for `provider` targeting `base_url` with `api_key`, backed by a
    /// local `rustls` (`ring` + `webpki-roots`) [`JsonTransport`].
    ///
    /// - [`LlmProvider::OpenAiChat`]: resolves `/chat/completions` and sends `Authorization: Bearer`.
    /// - [`LlmProvider::Gemini`]: resolves `/v1beta/models/{model}:{action}` per request and sends
    ///   `x-goog-api-key`.
    pub fn new(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
    ) -> Result<Self, LlmError> {
        let transport = JsonTransport::new(
            TransportConfig::default()
                .with_first_byte_timeout(DEFAULT_LLM_TIMEOUT)
                .with_total_wall_timeout(DEFAULT_LLM_TIMEOUT)
                .with_max_response_bytes(DEFAULT_MAX_RESPONSE_BYTES),
        )?;
        Self::with_transport(provider, base_url, api_key, transport)
    }

    /// Constructs an [`LlmClient`] with an explicit [`LlmProvider`] and custom [`JsonTransport`]
    /// (such as [`JsonTransport::from_handler`] or [`JsonTransport::from_router`]).
    pub fn with_transport(
        provider: LlmProvider,
        base_url: impl AsRef<str>,
        api_key: SecretString,
        transport: JsonTransport,
    ) -> Result<Self, LlmError> {
        let clean_base =
            HttpBaseUrl::parse(base_url.as_ref().trim()).map_err(ProtocolError::from)?;
        let endpoint_url = match provider {
            LlmProvider::OpenAiChat => resolve_openai_chat_completions_url(clean_base.as_str())
                .map_err(ProtocolError::from)?,
            LlmProvider::Gemini => clean_base.clone(),
        };
        let cfg = transport.config().clone();
        Ok(Self {
            transport,
            provider,
            base_url: clean_base,
            endpoint_url,
            api_key,
            timeout: cfg.total_wall_timeout,
            first_byte_timeout: Some(cfg.first_byte_timeout),
            chunk_idle_timeout: Some(cfg.chunk_idle_timeout),
            max_response_bytes: cfg.max_response_bytes,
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

    /// Returns the configured wire protocol provider.
    #[must_use]
    pub const fn provider(&self) -> LlmProvider {
        self.provider
    }

    /// Returns a reference to the underlying [`JsonTransport`].
    #[must_use]
    pub const fn transport(&self) -> &JsonTransport {
        &self.transport
    }

    /// Returns the normalized base URL.
    #[must_use]
    pub const fn base_url(&self) -> &HttpBaseUrl {
        &self.base_url
    }

    /// Returns the resolved `/chat/completions` endpoint URL (or base URL for Gemini).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Executes a non-streaming structured completion using the configured [`LlmProvider`].
    pub async fn complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<ChatCompletionResponse, LlmError> {
        let mut req = request.clone();
        req.stream = false;

        let opts = self.base_request_options(cancel);
        match self.provider {
            LlmProvider::OpenAiChat => {
                let payload = build_openai_chat_request(&req);
                let raw = self
                    .transport
                    .post_json_text(&self.endpoint_url, &payload, &opts)
                    .await?;
                Ok(parse_openai_chat_response(&raw)?)
            }
            LlmProvider::Gemini => {
                let target =
                    resolve_gemini_generate_content_url(self.base_url.as_str(), &req.model)?;
                let payload = build_gemini_generate_content_request(&req);
                let raw = self
                    .transport
                    .post_json_text(&target, &payload, &opts)
                    .await?;
                Ok(parse_gemini_generate_content_response(&raw)?)
            }
        }
    }

    /// Opens a truly incremental SSE completion stream using the configured [`LlmProvider`].
    pub async fn stream_complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancellationToken>,
    ) -> Result<LlmEventStream, LlmError> {
        let mut req = request.clone();
        req.stream = true;

        let mut opts = self
            .base_request_options(cancel)
            .with_header("accept", "text/event-stream");

        let stream = match self.provider {
            LlmProvider::OpenAiChat => {
                let payload = build_openai_chat_request(&req);
                self.transport
                    .post_json_stream(&self.endpoint_url, &payload, &opts)
                    .await?
            }
            LlmProvider::Gemini => {
                let target =
                    resolve_gemini_stream_generate_content_url(self.base_url.as_str(), &req.model)?;
                let payload = build_gemini_generate_content_request(&req);
                opts = opts.with_query_param("alt", "sse");
                self.transport
                    .post_json_stream(&target, &payload, &opts)
                    .await?
            }
        };

        Ok(LlmEventStream {
            provider: self.provider,
            stream,
            decoder: SseDataDecoder::new(),
            pending: VecDeque::new(),
            eof: false,
        })
    }

    fn base_request_options(&self, cancel: Option<CancellationToken>) -> RequestOptions {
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

        match self.provider {
            LlmProvider::OpenAiChat => opts.with_bearer_token(self.api_key.clone()),
            LlmProvider::Gemini => opts.with_secret_header("x-goog-api-key", self.api_key.clone()),
        }
    }
}

/// Incremental SSE event stream returned by [`LlmClient::stream_complete`].
pub struct LlmEventStream {
    provider: LlmProvider,
    stream: StreamResponse,
    decoder: SseDataDecoder,
    pending: VecDeque<StreamEvent>,
    eof: bool,
}

impl fmt::Debug for LlmEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmEventStream")
            .field("provider", &self.provider)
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
            let parsed = match self.provider {
                LlmProvider::OpenAiChat => parse_openai_sse_data(&frame)?,
                LlmProvider::Gemini => parse_gemini_sse_data(&frame)?,
            };
            if let Some(event) = parsed {
                self.pending.push_back(event);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use serde_json::json;
    use svrkit_http_client::{MockResponse, TransportConfig};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::*;
    use crate::chat::{ChatMessage, ToolCallAccumulator};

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
    }

    async fn spawn_mock_http_server(
        raw_response: Vec<u8>,
        delay: Duration,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req_buf = vec![0_u8; 4096];
            let n = stream.read(&mut req_buf).await.expect("read");
            let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
            req_text
        });
        (format!("http://{addr}/v1"), handle)
    }

    #[tokio::test]
    async fn llm_client_completes_over_http_chunked_response_with_bearer_header() {
        let body = r#"{"choices":[{"message":{"content":"hello world"}}]}"#;
        let chunk1 = &body[..20];
        let chunk2 = &body[20..];
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk1.len(),
            chunk1,
            chunk2.len(),
            chunk2
        );
        let (base_url, server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let transport =
            JsonTransport::new(TransportConfig::default().with_no_proxy(true)).expect("transport");
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            base_url,
            SecretString::from_str_value("sk-test-token"),
            transport,
        )
        .expect("client");

        let req = ChatCompletionRequest::new("gpt-test", vec![ChatMessage::user("hi")]);
        let resp = client.complete(&req, None).await.expect("complete");
        assert_eq!(resp.text.as_deref(), Some("hello world"));

        let received_req = server.await.expect("server join");
        assert!(received_req.contains("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            received_req
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-test-token")
        );
    }

    #[tokio::test]
    async fn llm_client_enforces_max_response_bytes_on_streamed_chunks() {
        let big = "a".repeat(256);
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            big.len(),
            big
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let transport =
            JsonTransport::new(TransportConfig::default().with_no_proxy(true)).expect("transport");
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            base_url,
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

    #[tokio::test]
    async fn llm_client_redacts_non_200_error_body_and_enforces_timeout() {
        let secret_body = "UPSTREAM_RAW_SECRET_PAYLOAD_SHOULD_NOT_LEAK_429";
        let raw_resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            secret_body.len(),
            secret_body
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let transport =
            JsonTransport::new(TransportConfig::default().with_no_proxy(true)).expect("transport");
        let client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            base_url,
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

        // Timeout handling
        let ok_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec();
        let (slow_url, _slow_server) =
            spawn_mock_http_server(ok_resp, Duration::from_millis(200)).await;
        let fast_transport =
            JsonTransport::new(TransportConfig::default().with_no_proxy(true)).expect("transport");
        let fast_client = LlmClient::with_transport(
            LlmProvider::OpenAiChat,
            slow_url,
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
    async fn llm_client_multi_protocol_streaming_openai_and_gemini_in_memory() {
        // OpenAI streaming with split UTF-8 + tool calls + [DONE]
        let openai_transport = JsonTransport::from_handler(
            TransportConfig::default(),
            |req| async move {
                assert_eq!(req.url.path(), "/v1/chat/completions");
                assert_eq!(req.header("authorization"), Some("Bearer sk-openai"));
                let (tx, rx) = mpsc::channel(8);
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
                Ok(MockResponse::stream(200, rx))
            },
        );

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

        // Gemini non-streaming & SSE streaming with x-goog-api-key + alt=sse
        let gemini_transport = JsonTransport::from_handler(
            TransportConfig::default(),
            |req| async move {
                assert_eq!(req.header("x-goog-api-key"), Some("gk-test"));
                if req.url.path().ends_with(":generateContent") {
                    MockResponse::json(
                        200,
                        &json!({
                            "candidates": [{
                                "finishReason": "STOP",
                                "content": { "parts": [{ "text": "```json\n{\"ok\":true}\n```" }] }
                            }]
                        }),
                    )
                } else {
                    assert!(req.url.path().ends_with(":streamGenerateContent"));
                    assert_eq!(req.query_param("alt"), Some("sse"));
                    let (tx, rx) = mpsc::channel(4);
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
                    Ok(MockResponse::stream(200, rx))
                }
            },
        );

        let gemini_client = LlmClient::with_transport(
            LlmProvider::Gemini,
            "https://generativelanguage.googleapis.com",
            SecretString::from_str_value("gk-test"),
            gemini_transport,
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
    }

    #[tokio::test(start_paused = true)]
    async fn llm_client_stream_complete_preempts_on_cancel_token() {
        let transport = JsonTransport::from_handler(TransportConfig::default(), |_req| async {
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let _ = tx
                    .send(Ok(Bytes::from_static(
                        b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n",
                    )))
                    .await;
                std::future::pending::<()>().await;
            });
            Ok(MockResponse::stream(200, rx))
        });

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
}

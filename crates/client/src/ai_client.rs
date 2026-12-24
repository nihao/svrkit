//! OpenAI-compatible and Google Gemini async AI client built on [`JsonTransport`] with explicit
//! local `rustls` `ring` TLS, bounded streaming, cooperative cancellation, and 0.2 API compatibility.

use std::collections::VecDeque;
use std::fmt;
use std::time::Duration;

use serde_json::Value;
use svrkit_config::SecretString;
use svrkit_runtime::cancel::CancelToken;

use crate::protocol::{
    AiProvider, ChatCompletionRequest, ChatCompletionResponse, ProtocolError, SseDataDecoder,
    StreamEvent, build_gemini_generate_content_request, build_openai_chat_request,
    parse_gemini_generate_content_response, parse_gemini_sse_data, parse_openai_chat_response,
    parse_openai_sse_data, resolve_gemini_generate_content_url,
    resolve_gemini_stream_generate_content_url, resolve_openai_chat_completions_url,
};
use crate::transport::{
    JsonTransport, RequestOptions, StreamResponse, TransportConfig, TransportError,
};
use crate::url::{CleanUrl, parse_clean_url};

pub use crate::protocol::strip_json_fence;

/// Default per-request timeout for AI completions (`12s`).
pub const DEFAULT_AI_TIMEOUT: Duration = Duration::from_secs(12);
/// Default maximum response body size (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_ERROR_BODY_PREVIEW_CHARS: usize = 256;
const MAX_ERROR_BODY_READ_BYTES: usize = 4096;

/// Errors returned by [`AiClient`] and OpenAI-compatible response parsing helpers.
#[derive(Debug, thiserror::Error)]
pub enum AiClientError {
    #[error("invalid AI endpoint URL: {0}")]
    InvalidUrl(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("AI request timed out after {timeout:?}")]
    Timeout { timeout: Duration },
    #[error("AI transport error: {0}")]
    Transport(String),
    #[error("AI response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("AI upstream returned HTTP {status}: {body_preview}")]
    HttpStatus { status: u16, body_preview: String },
    #[error("AI response body is not valid UTF-8")]
    InvalidUtf8,
    #[error("AI response JSON parse error: {0}")]
    InvalidJson(String),
    #[error("AI response contained no choices or empty content")]
    EmptyChoices,
}

impl From<TransportError> for AiClientError {
    fn from(err: TransportError) -> Self {
        match err {
            TransportError::InvalidUrl(e) => Self::InvalidUrl(e.to_string()),
            TransportError::TlsConfig => Self::TlsConfig(err.to_string()),
            TransportError::FirstByteTimeout { timeout }
            | TransportError::ChunkIdleTimeout { timeout }
            | TransportError::TotalWallTimeout { timeout } => Self::Timeout { timeout },
            TransportError::ResponseTooLarge { max_bytes } => Self::ResponseTooLarge { max_bytes },
            TransportError::HttpStatus { status } => Self::HttpStatus {
                status,
                body_preview: String::new(),
            },
            TransportError::InvalidUtf8 => Self::InvalidUtf8,
            TransportError::RequestSerialization | TransportError::ResponseDeserialization => {
                Self::InvalidJson(err.to_string())
            }
            TransportError::Cancelled => Self::Transport(err.to_string()),
            TransportError::InvalidRequest { reason } => Self::Transport(reason.to_owned()),
            TransportError::Transport { kind } => Self::Transport(kind.to_string()),
        }
    }
}

/// Errors returned by multi-protocol and streaming AI APIs
/// ([`AiClient::complete`], [`AiClient::stream_complete`], and [`AiEventStream::next_event`]).
///
/// Preserves explicit cancellation, timeout, size-limit, and HTTP status classification via
/// [`TransportError`] alongside pure protocol/SSE errors via [`ProtocolError`], without leaking
/// secrets, sensitive URLs, or raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AiCallError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

impl AiCallError {
    /// Returns `true` when the call was preempted by a [`CancelToken`].
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Transport(TransportError::Cancelled))
    }
}

/// Resolves a base URL into an OpenAI-compatible `/chat/completions` endpoint URL.
///
/// Validates the base URL via [`parse_clean_url`] (strict `http://` or `https://`, non-empty host,
/// no userinfo, no query, no fragment, no ambiguous paths), trims trailing `/`, and appends
/// `/chat/completions` unless the URL already ends with `/chat/completions`.
pub fn resolve_chat_completions_url(base_url: &str) -> Result<String, AiClientError> {
    resolve_openai_chat_completions_url(base_url)
        .map(|u| u.as_str().to_owned())
        .map_err(|err| AiClientError::InvalidUrl(err.to_string()))
}

/// Extracts `choices[0].message.content` from a raw chat completions JSON string.
pub fn extract_first_choice_content(raw_json: &str) -> Result<Value, AiClientError> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|err| AiClientError::InvalidJson(err.to_string()))?;
    let content = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|msg| msg.get("content"))
        .filter(|value| !value.is_null())
        .ok_or(AiClientError::EmptyChoices)?;
    Ok(content.clone())
}

/// Extracts text content from `choices[0].message.content`, supporting:
/// - `Value::String` (with [`strip_json_fence`] applied),
/// - `Value::Object` (serialized back to compact JSON),
/// - `Value::Array` of content parts containing `"text"` string fields (joined and fence-stripped).
pub fn extract_first_choice_text(raw_json: &str) -> Result<String, AiClientError> {
    let content = extract_first_choice_content(raw_json)?;
    match content {
        Value::String(text) => {
            let cleaned = strip_json_fence(&text);
            if cleaned.is_empty() {
                Err(AiClientError::EmptyChoices)
            } else {
                Ok(cleaned.to_owned())
            }
        }
        Value::Object(_) => serde_json::to_string(&content)
            .map_err(|err| AiClientError::InvalidJson(err.to_string())),
        Value::Array(parts) => {
            let mut combined = String::new();
            for part in &parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    combined.push_str(text);
                } else if let Some(text) = part.as_str() {
                    combined.push_str(text);
                }
            }
            let cleaned = strip_json_fence(&combined);
            if cleaned.is_empty() {
                Err(AiClientError::EmptyChoices)
            } else {
                Ok(cleaned.to_owned())
            }
        }
        _ => Err(AiClientError::EmptyChoices),
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    text.chars().take(max_chars).collect()
}

fn redact_secret(text: &str, secret: &str) -> String {
    if secret.is_empty() {
        text.to_owned()
    } else {
        text.replace(secret, "[REDACTED]")
    }
}

/// Async AI client powered by [`JsonTransport`] supporting both OpenAI Chat Completions and
/// Google Gemini `generateContent` / `streamGenerateContent` (non-streaming and incremental SSE).
///
/// Retains full `0.2` compatibility for `AiClient::new`, `endpoint_url`, `post_json`, and
/// `post_json_to`.
#[derive(Clone)]
pub struct AiClient {
    transport: JsonTransport,
    provider: AiProvider,
    base_url: CleanUrl,
    endpoint_url: CleanUrl,
    api_key: SecretString,
    timeout: Duration,
    first_byte_timeout: Option<Duration>,
    chunk_idle_timeout: Option<Duration>,
    max_response_bytes: usize,
}

impl fmt::Debug for AiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiClient")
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

impl AiClient {
    /// Constructs an OpenAI-compatible [`AiClient`] targeting `base_url` with bearer credential
    /// `api_key`, backed by a local `rustls` (`ring` + `webpki-roots`) [`JsonTransport`].
    pub fn new(base_url: impl Into<String>, api_key: SecretString) -> Result<Self, AiClientError> {
        let transport = JsonTransport::new(
            TransportConfig::default()
                .with_first_byte_timeout(DEFAULT_AI_TIMEOUT)
                .with_total_wall_timeout(DEFAULT_AI_TIMEOUT)
                .with_max_response_bytes(DEFAULT_MAX_RESPONSE_BYTES),
        )?;
        Self::with_transport(base_url, api_key, AiProvider::OpenAiChat, transport)
    }

    /// Constructs a Gemini [`AiClient`] targeting `base_url` (for example
    /// `https://generativelanguage.googleapis.com`) using the `x-goog-api-key` credential header.
    pub fn new_gemini(
        base_url: impl Into<String>,
        api_key: SecretString,
    ) -> Result<Self, AiClientError> {
        let transport = JsonTransport::new(
            TransportConfig::default()
                .with_first_byte_timeout(DEFAULT_AI_TIMEOUT)
                .with_total_wall_timeout(DEFAULT_AI_TIMEOUT)
                .with_max_response_bytes(DEFAULT_MAX_RESPONSE_BYTES),
        )?;
        Self::with_transport(base_url, api_key, AiProvider::Gemini, transport)
    }

    /// Constructs an [`AiClient`] with an explicit [`AiProvider`] and custom [`JsonTransport`]
    /// (such as [`JsonTransport::from_handler`] or [`JsonTransport::from_router`]).
    ///
    /// # Examples
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
    /// use serde_json::json;
    /// use svrkit_client::{
    ///     AiClient, AiProvider, ChatCompletionRequest, ChatMessage, JsonTransport, MockResponse,
    ///     TransportConfig,
    /// };
    /// use svrkit_config::SecretString;
    ///
    /// let transport = JsonTransport::from_handler(TransportConfig::default(), |_req| async {
    ///     MockResponse::json(
    ///         200,
    ///         &json!({ "choices": [{ "message": { "content": "pong" } }] }),
    ///     )
    /// });
    /// let client = AiClient::with_transport(
    ///     "https://api.example.com/v1",
    ///     SecretString::from_str_value("sk-demo"),
    ///     AiProvider::OpenAiChat,
    ///     transport,
    /// )
    /// .unwrap();
    /// let req = ChatCompletionRequest::new("model-a", vec![ChatMessage::user("ping")]);
    /// let resp = client.complete(&req, None).await.unwrap();
    /// assert_eq!(resp.text.as_deref(), Some("pong"));
    /// # });
    /// ```
    pub fn with_transport(
        base_url: impl Into<String>,
        api_key: SecretString,
        provider: AiProvider,
        transport: JsonTransport,
    ) -> Result<Self, AiClientError> {
        let raw_base = base_url.into();
        let clean_base = parse_clean_url(raw_base.trim())
            .map_err(|err| AiClientError::InvalidUrl(err.to_string()))?;
        let endpoint_url = match provider {
            AiProvider::OpenAiChat => resolve_openai_chat_completions_url(clean_base.as_str())
                .map_err(|err| AiClientError::InvalidUrl(err.to_string()))?,
            AiProvider::Gemini => clean_base.clone(),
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
    pub const fn provider(&self) -> AiProvider {
        self.provider
    }

    /// Returns a reference to the underlying [`JsonTransport`].
    #[must_use]
    pub const fn transport(&self) -> &JsonTransport {
        &self.transport
    }

    /// Returns the resolved `/chat/completions` endpoint URL (or base URL for Gemini).
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        self.endpoint_url.as_str()
    }

    /// Sends a raw JSON `POST` request to the resolved endpoint (0.2 compatibility API).
    pub async fn post_json(&self, body: &Value) -> Result<String, AiClientError> {
        self.post_json_to(self.endpoint_url.as_str(), body, None)
            .await
    }

    /// Sends a raw JSON `POST` request to an explicit `url` with an optional timeout override,
    /// reading the response incrementally while enforcing `max_response_bytes` (0.2 compatibility).
    pub async fn post_json_to(
        &self,
        url: &str,
        body: &Value,
        timeout_override: Option<Duration>,
    ) -> Result<String, AiClientError> {
        let target_url = parse_clean_url(url.trim())
            .map_err(|err| AiClientError::InvalidUrl(err.to_string()))?;
        let timeout = timeout_override.unwrap_or(self.timeout);
        let max_bytes = self.max_response_bytes;

        let opts = self
            .base_request_options(None)
            .with_first_byte_timeout(timeout)
            .with_chunk_idle_timeout(timeout)
            .with_total_wall_timeout(timeout)
            .with_max_response_bytes(max_bytes);

        let stream = self
            .transport
            .send_json_stream_raw(&target_url, body, &opts)
            .await?;

        let status = stream.status();
        if (200..=299).contains(&status) {
            stream.into_string().await.map_err(AiClientError::from)
        } else {
            let preview_cap = max_bytes.min(MAX_ERROR_BODY_READ_BYTES);
            let raw_preview = stream.read_bounded_prefix(preview_cap).await?;
            let text = String::from_utf8_lossy(&raw_preview);
            let redacted = redact_secret(&text, self.api_key.expose_secret());
            let body_preview = truncate_chars(&redacted, MAX_ERROR_BODY_PREVIEW_CHARS);
            Err(AiClientError::HttpStatus {
                status,
                body_preview,
            })
        }
    }

    /// Executes a non-streaming structured completion using the configured [`AiProvider`].
    pub async fn complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancelToken>,
    ) -> Result<ChatCompletionResponse, AiCallError> {
        let mut req = request.clone();
        req.stream = false;

        let opts = self.base_request_options(cancel);
        match self.provider {
            AiProvider::OpenAiChat => {
                let payload = build_openai_chat_request(&req);
                let raw = self
                    .transport
                    .post_json_text(&self.endpoint_url, &payload, &opts)
                    .await?;
                Ok(parse_openai_chat_response(&raw)?)
            }
            AiProvider::Gemini => {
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

    /// Opens a truly incremental SSE completion stream using the configured [`AiProvider`].
    pub async fn stream_complete(
        &self,
        request: &ChatCompletionRequest,
        cancel: Option<CancelToken>,
    ) -> Result<AiEventStream, AiCallError> {
        let mut req = request.clone();
        req.stream = true;

        let mut opts = self
            .base_request_options(cancel)
            .with_header("accept", "text/event-stream");

        let stream = match self.provider {
            AiProvider::OpenAiChat => {
                let payload = build_openai_chat_request(&req);
                self.transport
                    .post_json_stream(&self.endpoint_url, &payload, &opts)
                    .await?
            }
            AiProvider::Gemini => {
                let target =
                    resolve_gemini_stream_generate_content_url(self.base_url.as_str(), &req.model)?;
                let payload = build_gemini_generate_content_request(&req);
                opts = opts.with_query_param("alt", "sse");
                self.transport
                    .post_json_stream(&target, &payload, &opts)
                    .await?
            }
        };

        Ok(AiEventStream {
            provider: self.provider,
            stream,
            decoder: SseDataDecoder::new(),
            pending: VecDeque::new(),
            eof: false,
        })
    }

    fn base_request_options(&self, cancel: Option<CancelToken>) -> RequestOptions {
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
            AiProvider::OpenAiChat => opts.with_bearer_token(self.api_key.clone()),
            AiProvider::Gemini => opts.with_secret_header("x-goog-api-key", self.api_key.clone()),
        }
    }
}

/// Incremental SSE event stream returned by [`AiClient::stream_complete`].
pub struct AiEventStream {
    provider: AiProvider,
    stream: StreamResponse,
    decoder: SseDataDecoder,
    pending: VecDeque<StreamEvent>,
    eof: bool,
}

impl fmt::Debug for AiEventStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiEventStream")
            .field("provider", &self.provider)
            .field("stream", &self.stream)
            .field("pending_events", &self.pending.len())
            .field("eof", &self.eof)
            .finish()
    }
}

impl AiEventStream {
    /// Pulls the next decoded [`StreamEvent`] incrementally from the underlying bounded stream.
    pub async fn next_event(&mut self) -> Result<Option<StreamEvent>, AiCallError> {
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

    fn enqueue_frames(
        &mut self,
        frames: Vec<crate::protocol::SseDataFrame>,
    ) -> Result<(), AiCallError> {
        for frame in frames {
            let parsed = match self.provider {
                AiProvider::OpenAiChat => parse_openai_sse_data(&frame)?,
                AiProvider::Gemini => parse_gemini_sse_data(&frame)?,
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
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    use super::*;
    use crate::protocol::{ChatMessage, ToolCallAccumulator};
    use crate::transport::{MockResponse, TransportConfig};

    #[test]
    fn resolve_url_and_strip_fence_and_extract_choices_handle_all_shapes() {
        assert_eq!(
            resolve_chat_completions_url("https://api.example.com/v1/").expect("valid url"),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            resolve_chat_completions_url("http://127.0.0.1:8080/v1/chat/completions/")
                .expect("valid url"),
            "http://127.0.0.1:8080/v1/chat/completions"
        );
        assert!(matches!(
            resolve_chat_completions_url("ftp://api.example.com"),
            Err(AiClientError::InvalidUrl(_))
        ));
        assert!(matches!(
            resolve_chat_completions_url("https:///only-path"),
            Err(AiClientError::InvalidUrl(_))
        ));

        assert_eq!(
            strip_json_fence("```json\n{\"ok\":true}\n```"),
            "{\"ok\":true}"
        );
        assert_eq!(strip_json_fence("```\n[1, 2]\n```"), "[1, 2]");
        assert_eq!(strip_json_fence("  {\"plain\":1}  "), "{\"plain\":1}");
        assert_eq!(strip_json_fence("```json\nunclosed"), "```json\nunclosed");

        // String choice with fence
        let str_resp = json!({
            "choices": [{
                "message": { "content": "```json\n{\"score\":99}\n```" }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&str_resp).expect("string choice"),
            "{\"score\":99}"
        );

        // Object choice
        let obj_resp = json!({
            "choices": [{
                "message": { "content": { "answer": "yes" } }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&obj_resp).expect("object choice"),
            "{\"answer\":\"yes\"}"
        );

        // Array of content parts
        let arr_resp = json!({
            "choices": [{
                "message": {
                    "content": [
                        { "type": "text", "text": "```json\n{\"a\":" },
                        { "type": "text", "text": "1}\n```" }
                    ]
                }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&arr_resp).expect("array choice"),
            "{\"a\":1}"
        );

        assert!(matches!(
            extract_first_choice_text(r#"{"choices":[]}"#),
            Err(AiClientError::EmptyChoices)
        ));
        assert!(matches!(
            extract_first_choice_text("not-json"),
            Err(AiClientError::InvalidJson(_))
        ));
    }

    #[test]
    fn ai_client_builds_without_global_crypto_provider_and_redacts_debug() {
        let client = AiClient::new(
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
    async fn ai_client_posts_json_and_reads_chunked_response() {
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

        let client =
            AiClient::new(base_url, SecretString::from_str_value("sk-test-token")).expect("client");
        let raw = client
            .post_json(&json!({ "model": "gpt-test", "messages": [] }))
            .await
            .expect("post_json succeeded");
        assert_eq!(
            extract_first_choice_text(&raw).expect("choice text"),
            "hello world"
        );

        let received_req = server.await.expect("server join");
        assert!(received_req.contains("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            received_req
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-test-token")
        );
    }

    #[tokio::test]
    async fn ai_client_enforces_max_response_bytes_on_streamed_chunks() {
        let big = "a".repeat(256);
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            big.len(),
            big
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let client = AiClient::new(base_url, SecretString::from_str_value("sk-test"))
            .expect("client")
            .with_max_response_bytes(64);

        let err = client
            .post_json(&json!({}))
            .await
            .expect_err("response too large");
        assert!(matches!(
            err,
            AiClientError::ResponseTooLarge { max_bytes: 64 }
        ));
    }

    #[tokio::test]
    async fn ai_client_truncates_non_200_error_preview_safely_and_handles_timeout() {
        // Non-200 with multibyte UTF-8 characters exceeding 256 chars
        let err_body = "é".repeat(400);
        let raw_resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let client =
            AiClient::new(base_url, SecretString::from_str_value("sk-test")).expect("client");
        let err = client.post_json(&json!({})).await.expect_err("429 error");
        match err {
            AiClientError::HttpStatus {
                status,
                body_preview,
            } => {
                assert_eq!(status, 429);
                assert_eq!(body_preview.chars().count(), 256);
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }

        // Timeout handling
        let ok_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec();
        let (slow_url, _slow_server) =
            spawn_mock_http_server(ok_resp, Duration::from_millis(200)).await;
        let fast_client = AiClient::new(slow_url, SecretString::from_str_value("sk-test"))
            .expect("client")
            .with_timeout(Duration::from_millis(30));

        let timeout_err = fast_client
            .post_json(&json!({}))
            .await
            .expect_err("must time out");
        assert!(matches!(timeout_err, AiClientError::Timeout { .. }));
    }

    #[tokio::test]
    async fn ai_client_multi_protocol_streaming_openai_and_gemini_in_memory() {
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

        let openai_client = AiClient::with_transport(
            "https://api.openai.com/v1",
            SecretString::from_str_value("sk-openai"),
            AiProvider::OpenAiChat,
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

        let gemini_client = AiClient::with_transport(
            "https://generativelanguage.googleapis.com",
            SecretString::from_str_value("gk-test"),
            AiProvider::Gemini,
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
    async fn ai_client_stream_complete_preempts_on_cancel_token() {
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

        let client = AiClient::with_transport(
            "https://api.example.com/v1",
            SecretString::from_str_value("sk-secret"),
            AiProvider::OpenAiChat,
            transport,
        )
        .expect("client");

        let token = CancelToken::new();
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
        assert_eq!(err, AiCallError::Transport(TransportError::Cancelled));
    }
}

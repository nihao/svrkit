#![forbid(unsafe_code)]
//! Multi-protocol async LLM client and pluggable pure wire-protocol codecs (OpenAI Chat
//! Completions & Google Gemini AI Studio / Vertex AI `generateContent` / `streamGenerateContent`)
//! built on `svrkit-http-client`.
//!
//! # Core Invariants
//!
//! - **Extensible wire codecs**: [`LlmWireCodec`] separates pure zero-I/O protocol encoding and
//!   decoding (`codec/{openai,gemini}`) from the shared bounded transport shell ([`LlmClient`],
//!   [`LlmEventStream`]), allowing external providers via [`LlmClient::with_codec`].
//! - **Bounded streaming & cancellation**: incremental SSE decoding ([`SseDataDecoder`]), first-byte /
//!   chunk-idle / total-wall timeouts, `max_response_bytes`, and [`svrkit_runtime::cancel::CancellationToken`]
//!   preemption.
//! - **Redaction & no implicit retries**: credentials, sensitive query parameters, and raw upstream
//!   error bodies never appear in `Debug`/`Display` output; callers decide retry policy explicitly.
//!
//! # Example
//!
//! ```
//! # #[cfg(feature = "http-client")]
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use axum::Json;
//! use axum::routing::post;
//! use serde_json::json;
//! use svrkit_core::SecretString;
//! use svrkit_http_client::{JsonTransport, TransportConfig};
//! use svrkit_llm::{ChatCompletionRequest, ChatMessage, LlmClient, LlmProvider};
//!
//! let router = axum::Router::new().route(
//!     "/v1/chat/completions",
//!     post(|| async {
//!         Json(json!({ "choices": [{ "message": { "content": "pong" } }] }))
//!     }),
//! );
//! let transport = JsonTransport::from_router(TransportConfig::default(), router);
//!
//! let client = LlmClient::with_transport(
//!     LlmProvider::OpenAiChat,
//!     "https://api.example.com/v1",
//!     SecretString::from_str_value("sk-demo"),
//!     transport,
//! )
//! .unwrap();
//!
//! let req = ChatCompletionRequest::new("model-a", vec![ChatMessage::user("ping")]);
//! let resp = client.complete(&req, None).await.unwrap();
//! assert_eq!(resp.text.as_deref(), Some("pong"));
//! # });
//! ```

pub mod chat;
#[cfg(feature = "http-client")]
pub mod client;
pub mod codec;
pub mod port;
pub mod sse;

#[doc(inline)]
pub use codec::gemini;
#[doc(inline)]
pub use codec::openai;

pub use chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatMessage, ChatRole, ContentPart,
    GeminiSchemaField, JsonSchemaSpec, LlmProvider, ProtocolError, ReasoningEffort, StreamDelta,
    StreamEvent, ThinkingConfig, ThinkingLevel, TokenUsage, ToolCall, ToolCallAccumulator,
    ToolCallDelta, ToolChoice, ToolDefinition, strip_json_fence,
};
#[cfg(feature = "http-client")]
pub use client::{
    DEFAULT_LLM_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, LlmClient, LlmError, LlmEventStream,
};
pub use codec::gemini::{
    build_gemini_generate_content_request, build_gemini_json_schema_config,
    parse_gemini_generate_content_response, parse_gemini_sse_data,
    parse_gemini_sse_data_with_tool_index, resolve_gemini_generate_content_url,
    resolve_gemini_stream_generate_content_url,
};
pub use codec::openai::{
    build_openai_chat_request, build_openai_json_schema_response_format,
    parse_openai_chat_response, parse_openai_sse_data, resolve_openai_chat_completions_url,
};
pub use codec::{
    GeminiCodec, LlmWireCodec, OpenAiChatCodec, PreparedProviderRequest, ProviderAuthScheme,
};
pub use sse::{SseDataDecoder, SseDataFrame};

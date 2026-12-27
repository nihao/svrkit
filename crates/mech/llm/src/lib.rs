#![forbid(unsafe_code)]
//! Multi-protocol async LLM client and pluggable pure wire-protocol codecs (OpenAI Chat
//! Completions, OpenAI Responses, Google Gemini AI Studio / Vertex AI, and Anthropic Claude
//! Messages) built on `svrkit-http-client`.
//!
//! # Core Invariants
//!
//! - **Stateful extensible wire codecs**: [`LlmWireCodec`] and [`LlmStreamDecoder`] separate pure
//!   zero-I/O protocol encoding and stateful SSE decoding (`codec/{openai,openai_responses,gemini,anthropic}`)
//!   from the shared bounded transport shell ([`LlmClient`], [`LlmEventStream`]), allowing
//!   external providers via [`LlmClient::with_codec`].
//! - **Split streaming budgets & dual bulkheads**: separate `first_byte_timeout`,
//!   `chunk_idle_timeout`, optional `max_stream_duration`, and isolated `sync_max_in_flight` vs
//!   `stream_max_in_flight` RAII concurrency bulkheads with
//!   [`svrkit_runtime::cancel::CancellationToken`] preemption.
//! - **Dynamic token refresh & pre-first-token retry**: [`TokenProvider`] (`StaticBearerToken`,
//!   `DynamicTokenProvider` backed by `SingleflightTokenCache`) supports live OAuth/Vertex token
//!   refresh without recreating `LlmClient`; optional bounded transient retries occur strictly
//!   before the first stream event is emitted.
//! - **Bounded accumulation & redaction**: [`ToolCallAccumulator`] enforces explicit tool-call and
//!   byte bounds; credentials, sensitive query parameters, and raw upstream error bodies never
//!   appear in `Debug`/`Display` output.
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
//! use svrkit_http_client::HttpClientConfig;
//! use svrkit_llm::{ChatCompletionRequest, ChatMessage, LlmClient, LlmProvider};
//!
//! let router = axum::Router::new().route(
//!     "/v1/chat/completions",
//!     post(|| async {
//!         Json(json!({ "choices": [{ "message": { "content": "pong" } }] }))
//!     }),
//! );
//! let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), router);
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
//! assert_eq!(resp.text(), Some("pong"));
//! # });
//! ```

pub mod chat;
#[cfg(feature = "http-client")]
pub mod client;
pub mod codec;
pub mod port;
pub mod sse;

#[doc(inline)]
pub use codec::anthropic;
#[doc(inline)]
pub use codec::gemini;
#[doc(inline)]
pub use codec::openai;
#[doc(inline)]
pub use codec::openai_responses;

pub use chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatMessage, ChatResponse, ChatRole,
    ContentPart, DEFAULT_MAX_TOOL_ARGUMENTS_BYTES_PER_CALL, DEFAULT_MAX_TOOL_CALLS,
    DEFAULT_MAX_TOTAL_TOOL_ARGUMENTS_BYTES, FinishReason, GeminiSchemaField, JsonSchemaSpec,
    LlmProvider, ProtocolError, ReasoningEffort, StreamDelta, StreamEvent, ThinkingConfig,
    ThinkingLevel, TokenUsage, ToolCall, ToolCallAccumulator, ToolCallDelta, ToolChoice,
    ToolDefinition, strip_json_fence,
};
#[cfg(feature = "http-client")]
pub use client::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_MAX_STREAM_DURATION, DEFAULT_RETRY_INITIAL_BACKOFF, DEFAULT_RETRY_MAX_BACKOFF,
    DEFAULT_STREAM_MAX_IN_FLIGHT, DEFAULT_SYNC_MAX_IN_FLIGHT, DEFAULT_SYNC_TIMEOUT,
    DynamicTokenProvider, LlmClient, LlmClientConfig, LlmConfigError, LlmError, LlmEventStream,
    LlmRetryPolicy,
};
pub use codec::anthropic::{
    DEFAULT_ANTHROPIC_MAX_TOKENS, DEFAULT_ANTHROPIC_VERSION, build_anthropic_messages_request,
    parse_anthropic_messages_response, resolve_anthropic_messages_url,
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
pub use codec::openai_responses::{
    build_openai_responses_request, parse_openai_responses_response, resolve_openai_responses_url,
};
pub use codec::{
    AnthropicCodec, AnthropicStreamDecoder, GeminiCodec, GeminiStreamDecoder, LlmStreamDecoder,
    LlmWireCodec, OpenAiChatCodec, OpenAiChatStreamDecoder, OpenAiResponsesCodec,
    OpenAiResponsesStreamDecoder, PreparedProviderRequest, ProviderAuthScheme,
};
pub use port::{StaticBearerToken, TokenProvider, TokenProviderError};
pub use sse::{SseDataDecoder, SseDataFrame};

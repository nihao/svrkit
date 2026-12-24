#![forbid(unsafe_code)]
//! Outbound bounded HTTP/JSON transport, strict syntactic URL hygiene, and multi-protocol
//! streaming AI client primitives (OpenAI Chat Completions & Google Gemini) for `svrkit`.
//!
//! # Security Boundary
//!
//! [`parse_clean_url`] validates syntactic base-URL hygiene only (strict `http`/`https`, non-empty
//! host, no userinfo/query/fragment/ambiguous paths). It is **not** outbound authorization and is
//! **not** sufficient on its own to prevent SSRF; enforce host/IP/egress policy separately.
//!
//! # Example
//!
//! ```
//! # tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
//! use serde_json::{Value, json};
//! use svrkit_client::{
//!     JsonTransport, MockResponse, RequestOptions, TransportConfig, parse_clean_url,
//! };
//!
//! let transport = JsonTransport::from_handler(TransportConfig::default(), |_req| async {
//!     MockResponse::json(200, &json!({ "ok": true }))
//! });
//!
//! let url = parse_clean_url("https://api.example.com/v1/health").unwrap();
//! let body: Value = transport.get(&url, &RequestOptions::new()).await.unwrap();
//! assert_eq!(body["ok"], true);
//! # });
//! ```

pub mod ai_client;
pub mod protocol;
pub mod transport;
pub mod url;

pub use ai_client::{
    AiCallError, AiClient, AiClientError, AiEventStream, DEFAULT_AI_TIMEOUT,
    DEFAULT_MAX_RESPONSE_BYTES, extract_first_choice_content, extract_first_choice_text,
    resolve_chat_completions_url, strip_json_fence,
};
pub use protocol::{
    AiProvider, ChatCompletionRequest, ChatCompletionResponse, ChatMessage, ChatRole,
    DEFAULT_MAX_SSE_EVENT_BYTES, GeminiSchemaField, JsonSchemaSpec, ProtocolError, SseDataDecoder,
    SseDataFrame, StreamDelta, StreamEvent, TokenUsage, ToolCall, ToolCallAccumulator,
    ToolCallDelta, ToolDefinition, build_gemini_generate_content_request,
    build_gemini_json_schema_config, build_openai_chat_request,
    build_openai_json_schema_response_format, parse_gemini_generate_content_response,
    parse_gemini_sse_data, parse_openai_chat_response, parse_openai_sse_data,
    resolve_gemini_generate_content_url, resolve_gemini_stream_generate_content_url,
    resolve_openai_chat_completions_url,
};
pub use transport::{
    DEFAULT_CHUNK_IDLE_TIMEOUT, DEFAULT_FIRST_BYTE_TIMEOUT, DEFAULT_TOTAL_WALL_TIMEOUT, HttpMethod,
    JsonTransport, MockBody, MockRequest, MockResponse, RequestOptions, StreamResponse,
    TransportConfig, TransportError, TransportFailureKind,
};
pub use url::{CleanUrl, CleanUrlError, parse_clean_url};

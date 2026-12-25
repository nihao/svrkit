//! Pure, zero-I/O LLM wire-protocol abstraction ([`LlmWireCodec`]) and built-in provider codecs
//! ([`openai`], [`gemini`]).
//!
//! All modules under `protocol/` are strictly synchronous and side-effect free (`SK-AR-02`), so
//! adding a new provider dialect requires zero changes to [`crate::LlmClient`].

pub mod gemini;
pub mod openai;

use std::fmt::Debug;

use serde_json::Value;
use svrkit_http_client::HttpBaseUrl;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, LlmProvider, ProtocolError, StreamEvent,
};
use crate::sse::SseDataFrame;

/// Header authentication scheme applied by [`crate::LlmClient`] for a provider codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderAuthScheme {
    /// Sends `Authorization: Bearer <secret>`.
    Bearer,
    /// Sends `<header_name>: <secret>` (e.g. `x-goog-api-key` or `x-api-key`).
    SecretHeader(&'static str),
}

/// Pure, pre-serialized HTTP request plan produced by [`LlmWireCodec::prepare_request`].
#[derive(Debug, Clone, PartialEq)]
pub struct PreparedProviderRequest {
    pub url: HttpBaseUrl,
    pub query_params: Vec<(String, String)>,
    pub extra_headers: Vec<(String, String)>,
    pub auth_scheme: ProviderAuthScheme,
    pub body: Value,
}

/// Pure synchronous wire-protocol codec translating provider-neutral [`ChatCompletionRequest`]s
/// and upstream JSON/SSE payloads for a specific LLM dialect.
///
/// Implement this trait to plug in additional providers (Anthropic, OpenAI Responses, Bedrock,
/// internal gateways, etc.) via [`crate::LlmClient::with_codec`] without modifying `svrkit-llm`.
pub trait LlmWireCodec: Debug + Send + Sync {
    /// Stable provider identifier used for diagnostics.
    fn provider_name(&self) -> &'static str;

    /// Built-in [`LlmProvider`] tag corresponding to this codec (`LlmProvider::Custom` by default).
    fn provider_kind(&self) -> LlmProvider {
        LlmProvider::Custom
    }

    /// Resolves the static client-level endpoint URL from `base_url` at construction time.
    ///
    /// Providers with per-model URLs (such as Gemini) typically return `base_url.clone()` here
    /// and resolve the final action URL inside [`Self::prepare_request`].
    fn resolve_client_endpoint(
        &self,
        base_url: &HttpBaseUrl,
    ) -> Result<HttpBaseUrl, ProtocolError> {
        Ok(base_url.clone())
    }

    /// Prepares the target URL, query parameters, auth scheme, and JSON body for `request`.
    fn prepare_request(
        &self,
        base_url: &HttpBaseUrl,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> Result<PreparedProviderRequest, ProtocolError>;

    /// Decodes a non-streaming completion JSON response body.
    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError>;

    /// Decodes a single SSE `data:` frame into an optional [`StreamEvent`].
    fn decode_sse_frame(&self, frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError>;
}

pub use gemini::GeminiCodec;
pub use openai::OpenAiChatCodec;

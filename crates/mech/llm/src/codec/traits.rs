//! Pure, zero-I/O LLM wire-protocol codec trait ([`LlmWireCodec`]), stateful SSE decoder trait
//! ([`LlmStreamDecoder`]), authentication scheme, and pre-serialized request plan (`SK-AR-02`).

use std::fmt::Debug;

use serde_json::Value;
use svrkit_http::HttpBaseUrl;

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
    url: HttpBaseUrl,
    query_params: Vec<(String, String)>,
    extra_headers: Vec<(String, String)>,
    auth_scheme: ProviderAuthScheme,
    body: Value,
}

impl PreparedProviderRequest {
    /// Constructs a new [`PreparedProviderRequest`].
    #[must_use]
    pub const fn new(url: HttpBaseUrl, auth_scheme: ProviderAuthScheme, body: Value) -> Self {
        Self {
            url,
            query_params: Vec::new(),
            extra_headers: Vec::new(),
            auth_scheme,
            body,
        }
    }

    /// Appends a query parameter pair (e.g. `("alt", "sse")`).
    #[must_use]
    pub fn with_query_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.query_params.push((key.into(), value.into()));
        self
    }

    /// Sets all query parameter pairs.
    #[must_use]
    pub fn with_query_params(mut self, params: Vec<(String, String)>) -> Self {
        self.query_params = params;
        self
    }

    /// Appends an extra non-secret HTTP header (e.g. `("anthropic-version", "2023-06-01")`).
    #[must_use]
    pub fn with_extra_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    /// Sets all extra non-secret HTTP headers.
    #[must_use]
    pub fn with_extra_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.extra_headers = headers;
        self
    }

    /// Returns the resolved target URL.
    #[must_use]
    pub const fn url(&self) -> &HttpBaseUrl {
        &self.url
    }

    /// Returns query parameters to attach to the outbound request.
    #[must_use]
    pub fn query_params(&self) -> &[(String, String)] {
        &self.query_params
    }

    /// Returns extra non-secret headers to attach to the outbound request.
    #[must_use]
    pub fn extra_headers(&self) -> &[(String, String)] {
        &self.extra_headers
    }

    /// Returns the credential header scheme expected by the provider.
    #[must_use]
    pub const fn auth_scheme(&self) -> ProviderAuthScheme {
        self.auth_scheme
    }

    /// Returns the serialized JSON request payload.
    #[must_use]
    pub const fn body(&self) -> &Value {
        &self.body
    }
}

/// Stateful, per-stream zero-I/O SSE event decoder created by [`LlmWireCodec::new_stream_decoder`].
///
/// Preserves stream-scoped state across SSE frames (such as active Anthropic content blocks,
/// OpenAI Responses item-ID-to-slot mappings, or Gemini monotonic tool-call indices).
pub trait LlmStreamDecoder: Debug + Send {
    /// Decodes a single SSE frame (with optional `event:` name and `data:`) and appends zero or
    /// more [`StreamEvent`]s into `out`.
    fn decode_frame(
        &mut self,
        frame: &SseDataFrame,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), ProtocolError>;

    /// Invoked once at transport stream EOF after any trailing SSE frames have been pushed.
    fn finish(&mut self, _out: &mut Vec<StreamEvent>) -> Result<(), ProtocolError> {
        Ok(())
    }
}

/// Pure synchronous wire-protocol codec translating provider-neutral [`ChatCompletionRequest`]s
/// and upstream JSON/SSE payloads for a specific LLM dialect.
///
/// Implement this trait to plug in additional providers (Bedrock, internal gateways, etc.) via
/// [`crate::LlmClient::with_codec`] without modifying `svrkit-llm`.
pub trait LlmWireCodec: Debug + Send + Sync {
    /// Stable provider identifier used for diagnostics.
    fn provider_name(&self) -> &'static str;

    /// Built-in [`LlmProvider`] tag corresponding to this codec (`LlmProvider::Custom` by default).
    fn provider_kind(&self) -> LlmProvider {
        LlmProvider::Custom
    }

    /// Resolves the static client-level endpoint URL from `base_url` at construction time.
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

    /// Instantiates a fresh stateful [`LlmStreamDecoder`] scoped to a single streaming response.
    fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder>;
}

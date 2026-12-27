//! Provider-neutral conversation types, bounded tool-call assembly, reasoning/thinking
//! configuration, JSON Schema specs, stream events, and pure protocol errors shared across LLM
//! wire codecs.

mod tools;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use svrkit_http::HttpBaseUrlError;

pub use tools::{
    DEFAULT_MAX_TOOL_ARGUMENTS_BYTES_PER_CALL, DEFAULT_MAX_TOOL_CALLS,
    DEFAULT_MAX_TOTAL_TOOL_ARGUMENTS_BYTES, ToolCall, ToolCallAccumulator, ToolCallDelta,
    ToolChoice, ToolDefinition,
};

/// Supported built-in upstream LLM wire protocols.
///
/// For additional or custom upstream dialects, implement [`crate::codec::LlmWireCodec`] and
/// construct [`crate::LlmClient::with_codec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    OpenAiChat,
    OpenAiResponses,
    Gemini,
    VertexGemini,
    Anthropic,
    Custom,
}

/// Logical message role shared across LLM request builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Normalized provider-neutral completion termination reason.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    /// Model completed its turn naturally (`stop`, `STOP`, `end_turn`, `stop_sequence`, `completed`).
    Stop,
    /// Output stopped due to token limit (`length`, `MAX_TOKENS`, `max_tokens`, `max_output_tokens`).
    Length,
    /// Model stopped to invoke one or more tools (`tool_calls`, `function_call`, `tool_use`).
    ToolCalls,
    /// Output was withheld or refused by content policy (`content_filter`, `refusal`).
    ContentFilter,
    /// Output was blocked by provider safety filters (`SAFETY`, `PROHIBITED_CONTENT`, `BLOCKLIST`, `SPII`).
    Safety,
    /// Output was blocked due to recitation/copyright filter (`RECITATION`).
    Recitation,
    /// Unrecognized provider-specific finish reason preserved verbatim.
    Other(String),
}

impl FinishReason {
    /// Parses a provider wire-format finish/stop reason string into a normalized [`FinishReason`].
    #[must_use]
    pub fn from_wire(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed {
            "stop" | "STOP" | "end_turn" | "stop_sequence" | "completed" => Self::Stop,
            "length" | "MAX_TOKENS" | "max_tokens" | "max_output_tokens" | "incomplete" => {
                Self::Length
            }
            "tool_calls" | "function_call" | "tool_use" => Self::ToolCalls,
            "content_filter" | "CONTENT_FILTER" | "refusal" => Self::ContentFilter,
            "SAFETY" | "safety" | "PROHIBITED_CONTENT" | "BLOCKLIST" | "SPII" => Self::Safety,
            "RECITATION" | "recitation" => Self::Recitation,
            other => Self::Other(other.to_owned()),
        }
    }

    /// Returns a canonical snake_case string representation of this finish reason.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
            Self::ToolCalls => "tool_calls",
            Self::ContentFilter => "content_filter",
            Self::Safety => "safety",
            Self::Recitation => "recitation",
            Self::Other(raw) => raw.as_str(),
        }
    }
}

/// Reasoning effort level for reasoning-capable OpenAI-compatible models.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningEffort {
    None,
    Minimal,
    Low,
    Medium,
    High,
    #[serde(rename = "xhigh")]
    XHigh,
}

impl ReasoningEffort {
    /// Returns the wire-format lowercase string expected by OpenAI-compatible endpoints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }
}

/// Discrete thinking effort level for Gemini thinking models (`thinkingConfig.thinkingLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ThinkingLevel {
    Minimal,
    Low,
    Medium,
    High,
}

impl ThinkingLevel {
    /// Returns the wire-format uppercase string expected by Gemini `thinkingConfig.thinkingLevel`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "MINIMAL",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// Thinking configuration for Gemini and Anthropic thinking models.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    level: Option<ThinkingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    budget_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    include_thoughts: Option<bool>,
}

impl ThinkingConfig {
    /// Creates an empty [`ThinkingConfig`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            level: None,
            budget_tokens: None,
            include_thoughts: None,
        }
    }

    /// Configures a discrete [`ThinkingLevel`].
    #[must_use]
    pub const fn with_level(mut self, level: ThinkingLevel) -> Self {
        self.level = Some(level);
        self
    }

    /// Configures an explicit thinking token budget (`thinkingBudget` / `budget_tokens`).
    #[must_use]
    pub const fn with_budget_tokens(mut self, budget_tokens: u32) -> Self {
        self.budget_tokens = Some(budget_tokens);
        self
    }

    /// Controls whether model thought summaries are requested (`includeThoughts`).
    #[must_use]
    pub const fn with_include_thoughts(mut self, include_thoughts: bool) -> Self {
        self.include_thoughts = Some(include_thoughts);
        self
    }

    #[must_use]
    pub const fn level(&self) -> Option<ThinkingLevel> {
        self.level
    }

    #[must_use]
    pub const fn budget_tokens(&self) -> Option<u32> {
        self.budget_tokens
    }

    #[must_use]
    pub const fn include_thoughts(&self) -> Option<bool> {
        self.include_thoughts
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.level.is_none() && self.budget_tokens.is_none() && self.include_thoughts.is_none()
    }
}

/// Target field name when attaching a JSON Schema to Gemini `generationConfig`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GeminiSchemaField {
    #[default]
    ResponseSchema,
    ResponseJsonSchema,
}

/// Structured JSON Schema specification for constrained JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonSchemaSpec {
    name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    schema: Value,
    #[serde(default = "default_strict")]
    strict: bool,
    #[serde(default)]
    gemini_schema_field: GeminiSchemaField,
}

const fn default_strict() -> bool {
    true
}

impl JsonSchemaSpec {
    /// Creates a strict JSON Schema specification with the given `name` and `schema`.
    #[must_use]
    pub fn new(name: impl Into<String>, schema: Value) -> Self {
        Self {
            name: name.into(),
            description: None,
            schema,
            strict: true,
            gemini_schema_field: GeminiSchemaField::ResponseSchema,
        }
    }

    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    #[must_use]
    pub const fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    #[must_use]
    pub const fn with_gemini_schema_field(mut self, field: GeminiSchemaField) -> Self {
        self.gemini_schema_field = field;
        self
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    #[must_use]
    pub const fn schema(&self) -> &Value {
        &self.schema
    }

    #[must_use]
    pub const fn is_strict(&self) -> bool {
        self.strict
    }

    #[must_use]
    pub const fn gemini_schema_field(&self) -> GeminiSchemaField {
        self.gemini_schema_field
    }
}

/// Multimodal content part carried inside [`ChatMessage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    Text {
        text: String,
    },
    ImageUrl {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    InlineData {
        mime_type: String,
        data_base64: String,
    },
}

impl ContentPart {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    #[must_use]
    pub fn image_url(url: impl Into<String>) -> Self {
        Self::ImageUrl {
            url: url.into(),
            detail: None,
        }
    }

    #[must_use]
    pub fn image_url_with_detail(url: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::ImageUrl {
            url: url.into(),
            detail: Some(detail.into()),
        }
    }

    #[must_use]
    pub fn inline_data(mime_type: impl Into<String>, data_base64: impl Into<String>) -> Self {
        Self::InlineData {
            mime_type: mime_type.into(),
            data_base64: data_base64.into(),
        }
    }
}

/// Provider-neutral conversation message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    role: ChatRole,
    content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    parts: Vec<ContentPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::System,
            content: content.into(),
            parts: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::User,
            content: content.into(),
            parts: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn user_parts(parts: Vec<ContentPart>) -> Self {
        Self {
            role: ChatRole::User,
            content: String::new(),
            parts,
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_parts(mut self, parts: Vec<ContentPart>) -> Self {
        self.parts = parts;
        self
    }

    #[must_use]
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            parts: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub fn assistant_tool_calls(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
            parts: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            tool_calls,
        }
    }

    #[must_use]
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: ChatRole::Tool,
            content: content.into(),
            parts: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            tool_name: Some(tool_name.into()),
            tool_calls: Vec::new(),
        }
    }

    #[must_use]
    pub const fn role(&self) -> ChatRole {
        self.role
    }

    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    #[must_use]
    pub fn parts(&self) -> &[ContentPart] {
        &self.parts
    }

    #[must_use]
    pub fn tool_call_id(&self) -> Option<&str> {
        self.tool_call_id.as_deref()
    }

    #[must_use]
    pub fn tool_name(&self) -> Option<&str> {
        self.tool_name.as_deref()
    }

    #[must_use]
    pub fn tool_calls(&self) -> &[ToolCall] {
        &self.tool_calls
    }
}

/// Provider-neutral chat/content generation request specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    model: String,
    messages: Vec<ChatMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tool_choice: Option<ToolChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    response_schema: Option<JsonSchemaSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<ReasoningEffort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    thinking: Option<ThinkingConfig>,
    #[serde(default)]
    stream: bool,
}

impl ChatCompletionRequest {
    #[must_use]
    pub fn new(model: impl Into<String>, messages: Vec<ChatMessage>) -> Self {
        Self {
            model: model.into(),
            messages,
            temperature: None,
            max_tokens: None,
            tools: Vec::new(),
            tool_choice: None,
            response_schema: None,
            reasoning_effort: None,
            thinking: None,
            stream: false,
        }
    }

    #[must_use]
    pub const fn with_temperature(mut self, temperature: f64) -> Self {
        self.temperature = Some(temperature);
        self
    }

    #[must_use]
    pub const fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ToolDefinition>) -> Self {
        self.tools = tools;
        self
    }

    #[must_use]
    pub fn with_tool_choice(mut self, choice: ToolChoice) -> Self {
        self.tool_choice = Some(choice);
        self
    }

    #[must_use]
    pub fn with_response_schema(mut self, schema: JsonSchemaSpec) -> Self {
        self.response_schema = Some(schema);
        self
    }

    #[must_use]
    pub const fn with_reasoning_effort(mut self, effort: ReasoningEffort) -> Self {
        self.reasoning_effort = Some(effort);
        self
    }

    #[must_use]
    pub const fn with_thinking(mut self, thinking: ThinkingConfig) -> Self {
        self.thinking = Some(thinking);
        self
    }

    #[must_use]
    pub const fn with_stream(mut self, stream: bool) -> Self {
        self.stream = stream;
        self
    }

    #[must_use]
    pub fn model(&self) -> &str {
        &self.model
    }

    #[must_use]
    pub fn messages(&self) -> &[ChatMessage] {
        &self.messages
    }

    #[must_use]
    pub const fn temperature(&self) -> Option<f64> {
        self.temperature
    }

    #[must_use]
    pub const fn max_tokens(&self) -> Option<u32> {
        self.max_tokens
    }

    #[must_use]
    pub fn tools(&self) -> &[ToolDefinition] {
        &self.tools
    }

    #[must_use]
    pub const fn tool_choice(&self) -> Option<&ToolChoice> {
        self.tool_choice.as_ref()
    }

    #[must_use]
    pub const fn response_schema(&self) -> Option<&JsonSchemaSpec> {
        self.response_schema.as_ref()
    }

    #[must_use]
    pub const fn reasoning_effort(&self) -> Option<ReasoningEffort> {
        self.reasoning_effort
    }

    #[must_use]
    pub const fn thinking(&self) -> Option<&ThinkingConfig> {
        self.thinking.as_ref()
    }

    #[must_use]
    pub const fn is_stream(&self) -> bool {
        self.stream
    }
}

/// Token usage counts parsed from provider metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
    total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reasoning_tokens: Option<u64>,
}

impl TokenUsage {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            prompt_tokens: None,
            completion_tokens: None,
            total_tokens: None,
            cached_tokens: None,
            reasoning_tokens: None,
        }
    }

    #[must_use]
    pub const fn with_prompt_tokens(mut self, count: u64) -> Self {
        self.prompt_tokens = Some(count);
        self
    }

    #[must_use]
    pub const fn with_completion_tokens(mut self, count: u64) -> Self {
        self.completion_tokens = Some(count);
        self
    }

    #[must_use]
    pub const fn with_total_tokens(mut self, count: u64) -> Self {
        self.total_tokens = Some(count);
        self
    }

    #[must_use]
    pub const fn with_cached_tokens(mut self, count: u64) -> Self {
        self.cached_tokens = Some(count);
        self
    }

    #[must_use]
    pub const fn with_reasoning_tokens(mut self, count: u64) -> Self {
        self.reasoning_tokens = Some(count);
        self
    }

    #[must_use]
    pub const fn prompt_tokens(&self) -> Option<u64> {
        self.prompt_tokens
    }

    #[must_use]
    pub const fn completion_tokens(&self) -> Option<u64> {
        self.completion_tokens
    }

    #[must_use]
    pub const fn total_tokens(&self) -> Option<u64> {
        self.total_tokens
    }

    #[must_use]
    pub const fn cached_tokens(&self) -> Option<u64> {
        self.cached_tokens
    }

    #[must_use]
    pub const fn reasoning_tokens(&self) -> Option<u64> {
        self.reasoning_tokens
    }
}

/// Provider-neutral non-streaming completion response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    text: Option<String>,
    tool_calls: Vec<ToolCall>,
    finish_reason: Option<FinishReason>,
    usage: Option<TokenUsage>,
}

/// Ergonomic alias for [`ChatCompletionResponse`].
pub type ChatResponse = ChatCompletionResponse;

impl ChatCompletionResponse {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            text: None,
            tool_calls: Vec::new(),
            finish_reason: None,
            usage: None,
        }
    }

    #[must_use]
    pub fn with_text(mut self, text: Option<String>) -> Self {
        self.text = text;
        self
    }

    #[must_use]
    pub fn with_tool_calls(mut self, tool_calls: Vec<ToolCall>) -> Self {
        self.tool_calls = tool_calls;
        self
    }

    #[must_use]
    pub fn with_finish_reason(mut self, finish_reason: Option<FinishReason>) -> Self {
        self.finish_reason = finish_reason;
        self
    }

    #[must_use]
    pub const fn with_usage(mut self, usage: Option<TokenUsage>) -> Self {
        self.usage = usage;
        self
    }

    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    #[must_use]
    pub fn tool_calls(&self) -> &[ToolCall] {
        &self.tool_calls
    }

    #[must_use]
    pub const fn finish_reason(&self) -> Option<&FinishReason> {
        self.finish_reason.as_ref()
    }

    #[must_use]
    pub const fn usage(&self) -> Option<&TokenUsage> {
        self.usage.as_ref()
    }

    #[must_use]
    pub fn stripped_json_text(&self) -> Option<&str> {
        self.text
            .as_deref()
            .map(strip_json_fence)
            .filter(|s| !s.is_empty())
    }
}

/// Provider-neutral streaming delta extracted from an SSE event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDelta {
    text: String,
    tool_calls: Vec<ToolCallDelta>,
    finish_reason: Option<FinishReason>,
    usage: Option<TokenUsage>,
}

impl StreamDelta {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            text: String::new(),
            tool_calls: Vec::new(),
            finish_reason: None,
            usage: None,
        }
    }

    #[must_use]
    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.text = text.into();
        self
    }

    #[must_use]
    pub fn with_tool_calls(mut self, tool_calls: Vec<ToolCallDelta>) -> Self {
        self.tool_calls = tool_calls;
        self
    }

    pub fn push_tool_call(&mut self, delta: ToolCallDelta) {
        self.tool_calls.push(delta);
    }

    pub fn push_text(&mut self, text: &str) {
        self.text.push_str(text);
    }

    #[must_use]
    pub fn with_finish_reason(mut self, finish_reason: Option<FinishReason>) -> Self {
        self.finish_reason = finish_reason;
        self
    }

    #[must_use]
    pub const fn with_usage(mut self, usage: Option<TokenUsage>) -> Self {
        self.usage = usage;
        self
    }

    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn tool_calls(&self) -> &[ToolCallDelta] {
        &self.tool_calls
    }

    #[must_use]
    pub const fn finish_reason(&self) -> Option<&FinishReason> {
        self.finish_reason.as_ref()
    }

    #[must_use]
    pub const fn usage(&self) -> Option<&TokenUsage> {
        self.usage.as_ref()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
            && self.tool_calls.is_empty()
            && self.finish_reason.is_none()
            && self.usage.is_none()
    }
}

/// Provider-neutral streaming event yielded while consuming an SSE response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamEvent {
    Delta(StreamDelta),
    Done,
}

/// Pure protocol decoding and request construction errors.
///
/// Messages intentionally avoid echoing raw upstream response bodies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("invalid endpoint URL: {0}")]
    InvalidUrl(#[from] HttpBaseUrlError),
    #[error("invalid model identifier")]
    InvalidModel,
    #[error("SSE stream contained invalid UTF-8")]
    InvalidUtf8,
    #[error("SSE event exceeded maximum buffered size of {max_bytes} bytes")]
    SseEventTooLarge { max_bytes: usize },
    #[error("upstream payload is not valid JSON")]
    InvalidJson,
    #[error("upstream payload contained no text, tool calls, or finish reason")]
    EmptyResponse,
    #[error("upstream payload is missing required field `{0}`")]
    MissingField(&'static str),
    #[error("tool call arguments are not valid JSON")]
    InvalidToolArguments,
    #[error("tool call accumulator limit exceeded ({reason}; limit={limit})")]
    ToolCallLimitExceeded { reason: &'static str, limit: usize },
    #[error("upstream SSE stream reported a provider error event")]
    UpstreamStreamError,
}

impl From<ProtocolError> for svrkit_core::ApplicationError {
    fn from(err: ProtocolError) -> Self {
        use svrkit_core::ErrorKind;
        match &err {
            ProtocolError::InvalidUrl(_) | ProtocolError::InvalidModel => {
                Self::bad_request("INVALID_LLM_REQUEST", "Invalid LLM request parameters")
                    .with_source(err)
            }
            ProtocolError::InvalidUtf8
            | ProtocolError::SseEventTooLarge { .. }
            | ProtocolError::InvalidJson
            | ProtocolError::EmptyResponse
            | ProtocolError::MissingField(_)
            | ProtocolError::InvalidToolArguments
            | ProtocolError::ToolCallLimitExceeded { .. }
            | ProtocolError::UpstreamStreamError => Self::new(
                ErrorKind::BadGateway,
                "LLM_PROTOCOL_ERROR",
                "Upstream LLM returned an invalid response",
            )
            .with_source(err),
        }
    }
}

/// Strips optional Markdown code fences (```` ```json ... ``` ```` or ```` ``` ... ``` ````)
/// surrounding a JSON payload, supporting both LF and CRLF line endings.
#[must_use]
pub fn strip_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    let Some(after_open) = trimmed.strip_prefix("```") else {
        return trimmed;
    };
    let Some((header, rest)) = after_open.split_once('\n') else {
        return trimmed;
    };
    let header_trimmed = header.trim();
    if !header_trimmed.is_empty()
        && !header_trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return trimmed;
    }
    let Some(inner) = rest.trim_end().strip_suffix("```") else {
        return trimmed;
    };
    inner.trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_json_fence_handles_labeled_unlabeled_plain_and_unclosed_inputs() {
        assert_eq!(
            strip_json_fence("```json\n{\"ok\":true}\n```"),
            "{\"ok\":true}"
        );
        assert_eq!(strip_json_fence("```\r\n[1, 2]\r\n```"), "[1, 2]");
        assert_eq!(strip_json_fence("  {\"plain\":1}  "), "{\"plain\":1}");
        assert_eq!(strip_json_fence("```json\nunclosed"), "```json\nunclosed");
    }

    #[test]
    fn finish_reason_normalizes_all_provider_wire_values() {
        assert_eq!(FinishReason::from_wire("stop"), FinishReason::Stop);
        assert_eq!(FinishReason::from_wire("STOP"), FinishReason::Stop);
        assert_eq!(FinishReason::from_wire("end_turn"), FinishReason::Stop);
        assert_eq!(FinishReason::from_wire("completed"), FinishReason::Stop);
        assert_eq!(FinishReason::from_wire("length"), FinishReason::Length);
        assert_eq!(FinishReason::from_wire("MAX_TOKENS"), FinishReason::Length);
        assert_eq!(FinishReason::from_wire("max_tokens"), FinishReason::Length);
        assert_eq!(
            FinishReason::from_wire("max_output_tokens"),
            FinishReason::Length
        );
        assert_eq!(
            FinishReason::from_wire("tool_calls"),
            FinishReason::ToolCalls
        );
        assert_eq!(FinishReason::from_wire("tool_use"), FinishReason::ToolCalls);
        assert_eq!(
            FinishReason::from_wire("content_filter"),
            FinishReason::ContentFilter
        );
        assert_eq!(
            FinishReason::from_wire("refusal"),
            FinishReason::ContentFilter
        );
        assert_eq!(FinishReason::from_wire("SAFETY"), FinishReason::Safety);
        assert_eq!(
            FinishReason::from_wire("RECITATION"),
            FinishReason::Recitation
        );
        assert_eq!(
            FinishReason::from_wire("custom_reason"),
            FinishReason::Other("custom_reason".to_owned())
        );
    }
}

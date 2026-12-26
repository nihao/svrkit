//! Provider-neutral conversation types, tool-call assembly, reasoning/thinking configuration,
//! JSON Schema specs, stream events, and pure protocol errors shared across LLM wire codecs.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use svrkit_http::HttpBaseUrlError;

/// Supported built-in upstream LLM wire protocols.
///
/// For additional or custom upstream dialects, implement [`crate::codec::LlmWireCodec`] and
/// construct [`crate::LlmClient::with_codec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProvider {
    OpenAiChat,
    Gemini,
    VertexGemini,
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

/// Thinking configuration for Gemini thinking models (`generationConfig.thinkingConfig`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThinkingConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<ThinkingLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_thoughts: Option<bool>,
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

    /// Configures an explicit thinking token budget (`thinkingBudget`).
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

    /// Returns `true` when no thinking fields are configured.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.level.is_none() && self.budget_tokens.is_none() && self.include_thoughts.is_none()
    }
}

/// Controls how the model selects among declared function tools.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolChoice {
    /// Model decides whether to call a tool or reply directly.
    Auto,
    /// Forbids tool calls on this turn (useful for final synthesis turns).
    None,
    /// Requires the model to invoke at least one declared tool.
    Required,
    /// Forces the model to invoke the specifically named tool.
    Named(String),
}

/// A single function/tool invocation produced or supplied in a conversation turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub arguments: Value,
    /// Opaque provider thought signature attached to a tool call (required by Gemini thinking
    /// models when replaying multi-turn function calls).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

impl ToolCall {
    /// Creates a [`ToolCall`] with `name` and structured `arguments`.
    #[must_use]
    pub fn new(name: impl Into<String>, arguments: Value) -> Self {
        Self {
            id: None,
            name: name.into(),
            arguments,
            thought_signature: None,
        }
    }

    /// Attaches an optional provider call identifier.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Attaches an opaque provider thought signature for multi-turn replay.
    #[must_use]
    pub fn with_thought_signature(mut self, signature: impl Into<String>) -> Self {
        self.thought_signature = Some(signature.into());
        self
    }
}

/// An incremental tool-call chunk emitted by an SSE stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallDelta {
    pub index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Incremental JSON arguments text fragment (OpenAI streaming style).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub arguments_delta: String,
    /// Complete structured arguments value when emitted atomically (Gemini streaming style).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments_value: Option<Value>,
    /// Opaque provider thought signature attached to this tool-call part.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

/// Function/tool schema declaration passed to a model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub parameters: Value,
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
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub schema: Value,
    #[serde(default = "default_strict")]
    pub strict: bool,
    #[serde(default)]
    pub gemini_schema_field: GeminiSchemaField,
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

    /// Sets an optional schema description.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Controls OpenAI `strict` schema adherence.
    #[must_use]
    pub const fn with_strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Selects which Gemini `generationConfig` schema key to emit.
    #[must_use]
    pub const fn with_gemini_schema_field(mut self, field: GeminiSchemaField) -> Self {
        self.gemini_schema_field = field;
        self
    }
}

/// Multimodal content part carried inside [`ChatMessage::parts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    /// Plain text segment.
    Text { text: String },
    /// Remote or `data:` image URL (OpenAI `image_url` / Gemini `fileData`).
    ImageUrl {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// Base64-encoded inline binary payload (Gemini `inlineData` / OpenAI `data:` URI).
    InlineData {
        mime_type: String,
        data_base64: String,
    },
}

impl ContentPart {
    /// Creates a plain-text content part.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    /// Creates an image-URL content part.
    #[must_use]
    pub fn image_url(url: impl Into<String>) -> Self {
        Self::ImageUrl {
            url: url.into(),
            detail: None,
        }
    }

    /// Creates an image-URL content part with explicit detail hint (e.g. `"low"` / `"high"`).
    #[must_use]
    pub fn image_url_with_detail(url: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::ImageUrl {
            url: url.into(),
            detail: Some(detail.into()),
        }
    }

    /// Creates an inline Base64 multimodal data part (e.g. `"image/jpeg"`).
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
    pub role: ChatRole,
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<ContentPart>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    /// Creates a system instruction message.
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

    /// Creates a user text message.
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

    /// Creates a multimodal user message carrying explicit [`ContentPart`] items.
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

    /// Attaches multimodal [`ContentPart`] items to this message.
    #[must_use]
    pub fn with_parts(mut self, parts: Vec<ContentPart>) -> Self {
        self.parts = parts;
        self
    }

    /// Creates an assistant text message.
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

    /// Creates an assistant message carrying tool calls and optional accompanying text.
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

    /// Creates a tool result message bound to a prior tool invocation.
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
}

/// Provider-neutral chat/content generation request specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolDefinition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_schema: Option<JsonSchemaSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<ReasoningEffort>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<ThinkingConfig>,
    #[serde(default)]
    pub stream: bool,
}

impl ChatCompletionRequest {
    /// Creates a non-streaming request for `model` and `messages`.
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

    /// Sets sampling temperature.
    #[must_use]
    pub const fn with_temperature(mut self, temperature: f64) -> Self {
        self.temperature = Some(temperature);
        self
    }

    /// Sets maximum output tokens.
    #[must_use]
    pub const fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Declares available function tools.
    #[must_use]
    pub fn with_tools(mut self, tools: Vec<ToolDefinition>) -> Self {
        self.tools = tools;
        self
    }

    /// Controls tool selection behavior (e.g. [`ToolChoice::None`] on a final synthesis turn).
    #[must_use]
    pub fn with_tool_choice(mut self, choice: ToolChoice) -> Self {
        self.tool_choice = Some(choice);
        self
    }

    /// Attaches a structured JSON Schema constraint.
    #[must_use]
    pub fn with_response_schema(mut self, schema: JsonSchemaSpec) -> Self {
        self.response_schema = Some(schema);
        self
    }

    /// Configures OpenAI-compatible reasoning effort (`reasoning_effort`).
    #[must_use]
    pub const fn with_reasoning_effort(mut self, effort: ReasoningEffort) -> Self {
        self.reasoning_effort = Some(effort);
        self
    }

    /// Configures Gemini thinking behavior (`generationConfig.thinkingConfig`).
    #[must_use]
    pub const fn with_thinking(mut self, thinking: ThinkingConfig) -> Self {
        self.thinking = Some(thinking);
        self
    }

    /// Enables or disables streaming mode on the request specification.
    #[must_use]
    pub const fn with_stream(mut self, stream: bool) -> Self {
        self.stream = stream;
        self
    }
}

/// Token usage counts parsed from provider metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub total_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
}

/// Provider-neutral non-streaming completion response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    pub text: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub finish_reason: Option<String>,
    pub usage: Option<TokenUsage>,
}

impl ChatCompletionResponse {
    /// Returns the text content with optional Markdown JSON code fences stripped.
    #[must_use]
    pub fn stripped_json_text(&self) -> Option<&str> {
        self.text
            .as_deref()
            .map(strip_json_fence)
            .filter(|s| !s.is_empty())
    }
}

/// Provider-neutral streaming delta extracted from an SSE `data:` frame.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamDelta {
    pub text: String,
    pub tool_calls: Vec<ToolCallDelta>,
    pub finish_reason: Option<String>,
    pub usage: Option<TokenUsage>,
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
    #[error("upstream payload contained no text or tool calls")]
    EmptyResponse,
    #[error("upstream payload is missing required field `{0}`")]
    MissingField(&'static str),
    #[error("tool call arguments are not valid JSON")]
    InvalidToolArguments,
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
            | ProtocolError::InvalidToolArguments => Self::new(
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

/// Pure accumulator that stitches streaming [`ToolCallDelta`] chunks into finalized [`ToolCall`]s.
#[derive(Debug, Default, Clone)]
pub struct ToolCallAccumulator {
    entries: BTreeMap<usize, PendingToolCall>,
}

#[derive(Debug, Default, Clone)]
struct PendingToolCall {
    id: Option<String>,
    name: String,
    arguments_buf: String,
    arguments_value: Option<Value>,
    thought_signature: Option<String>,
}

impl ToolCallAccumulator {
    /// Creates an empty accumulator.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Merges a streaming [`ToolCallDelta`] into its indexed slot.
    pub fn push(&mut self, delta: ToolCallDelta) {
        let entry = self.entries.entry(delta.index).or_default();
        if let Some(id) = delta.id {
            entry.id = Some(id);
        }
        if let Some(name) = delta.name {
            entry.name.push_str(&name);
        }
        if !delta.arguments_delta.is_empty() {
            entry.arguments_buf.push_str(&delta.arguments_delta);
        }
        if let Some(val) = delta.arguments_value {
            entry.arguments_value = Some(val);
        }
        if let Some(sig) = delta.thought_signature {
            entry.thought_signature = Some(sig);
        }
    }

    /// Consumes the accumulator and parses all accumulated tool calls into [`ToolCall`]s.
    pub fn finish(self) -> Result<Vec<ToolCall>, ProtocolError> {
        let mut calls = Vec::with_capacity(self.entries.len());
        for (_, pending) in self.entries {
            if pending.name.is_empty() {
                return Err(ProtocolError::MissingField("tool_calls[].function.name"));
            }
            let arguments = if let Some(val) = pending.arguments_value {
                val
            } else if pending.arguments_buf.trim().is_empty() {
                Value::Object(Map::new())
            } else {
                serde_json::from_str::<Value>(&pending.arguments_buf)
                    .map_err(|_| ProtocolError::InvalidToolArguments)?
            };
            calls.push(ToolCall {
                id: pending.id,
                name: pending.name,
                arguments,
                thought_signature: pending.thought_signature,
            });
        }
        Ok(calls)
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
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
    fn tool_call_accumulator_preserves_thought_signature() {
        let mut acc = ToolCallAccumulator::new();
        acc.push(ToolCallDelta {
            index: 0,
            id: Some("call_1".to_owned()),
            name: Some("lookup".to_owned()),
            arguments_delta: String::new(),
            arguments_value: Some(serde_json::json!({ "id": 7 })),
            thought_signature: Some("sig-abc-123".to_owned()),
        });
        let calls = acc.finish().expect("finish");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].thought_signature.as_deref(), Some("sig-abc-123"));
    }
}

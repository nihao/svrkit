//! Pure protocol ADTs for OpenAI Chat Completions and Gemini `generateContent` /
//! `streamGenerateContent`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::url::CleanUrlError;

/// Supported upstream AI wire protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiProvider {
    OpenAiChat,
    Gemini,
}

/// Logical message role shared across OpenAI and Gemini request builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

/// A single function/tool invocation produced or supplied in a conversation turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub arguments: Value,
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

/// Provider-neutral conversation message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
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
            tool_call_id: None,
            tool_name: None,
            tool_calls: Vec::new(),
        }
    }

    /// Creates an assistant text message.
    #[must_use]
    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: ChatRole::Assistant,
            content: content.into(),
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
    pub response_schema: Option<JsonSchemaSpec>,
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
            response_schema: None,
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

    /// Attaches a structured JSON Schema constraint.
    #[must_use]
    pub fn with_response_schema(mut self, schema: JsonSchemaSpec) -> Self {
        self.response_schema = Some(schema);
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
            .map(super::pure::strip_json_fence)
            .filter(|s| !s.is_empty())
    }
}

/// Decoded Server-Sent Events `data:` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseDataFrame {
    /// Joined multi-line `data:` payload for a single SSE event.
    Data(String),
    /// Terminal `[DONE]` sentinel frame.
    Done,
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
    InvalidUrl(#[from] CleanUrlError),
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

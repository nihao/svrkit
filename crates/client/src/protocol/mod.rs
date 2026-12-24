//! Pure, zero-I/O protocol builders and parsers for OpenAI Chat Completions and
//! Google Gemini `generateContent` / `streamGenerateContent`.

mod model;
mod pure;

pub use model::{
    AiProvider, ChatCompletionRequest, ChatCompletionResponse, ChatMessage, ChatRole,
    GeminiSchemaField, JsonSchemaSpec, ProtocolError, SseDataFrame, StreamDelta, StreamEvent,
    TokenUsage, ToolCall, ToolCallDelta, ToolDefinition,
};
pub use pure::{
    DEFAULT_MAX_SSE_EVENT_BYTES, SseDataDecoder, ToolCallAccumulator,
    build_gemini_generate_content_request, build_gemini_json_schema_config,
    build_openai_chat_request, build_openai_json_schema_response_format,
    parse_gemini_generate_content_response, parse_gemini_sse_data, parse_openai_chat_response,
    parse_openai_sse_data, resolve_gemini_generate_content_url,
    resolve_gemini_stream_generate_content_url, resolve_openai_chat_completions_url,
    strip_json_fence,
};

//! Pure protocol functions for OpenAI Chat Completions, Gemini `generateContent` /
//! `streamGenerateContent`, incremental SSE `data:` decoding, Markdown JSON fence stripping,
//! tool-call assembly, and JSON Schema payload construction.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::url::{CleanUrl, CleanUrlError, parse_clean_url};

use super::model::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, GeminiSchemaField, JsonSchemaSpec,
    ProtocolError, SseDataFrame, StreamDelta, StreamEvent, TokenUsage, ToolCall, ToolCallDelta,
};

/// Default upper bound on buffered bytes for a single SSE event (`1 MiB`).
pub const DEFAULT_MAX_SSE_EVENT_BYTES: usize = 1024 * 1024;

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

/// Resolves a clean base URL into an OpenAI-compatible `/chat/completions` [`CleanUrl`].
pub fn resolve_openai_chat_completions_url(base_url: &str) -> Result<CleanUrl, CleanUrlError> {
    let clean = parse_clean_url(base_url.trim())?;
    if clean.path().ends_with("/chat/completions") {
        Ok(clean)
    } else {
        clean.join_path("/chat/completions")
    }
}

/// Validates a Gemini model identifier (accepting `"gemini-2.0-flash"` or `"models/gemini-2.0-flash"`
/// and returning the bare model id).
fn normalize_gemini_model(model: &str) -> Result<&str, ProtocolError> {
    let stripped = model.strip_prefix("models/").unwrap_or(model);
    if stripped.is_empty()
        || stripped.len() > 128
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || stripped == "."
        || stripped == ".."
    {
        return Err(ProtocolError::InvalidModel);
    }
    Ok(stripped)
}

fn resolve_gemini_action_url(
    base_url: &str,
    model: &str,
    action: &str,
) -> Result<CleanUrl, ProtocolError> {
    let clean = parse_clean_url(base_url.trim())?;
    let model_id = normalize_gemini_model(model)?;
    let path = clean.path();
    let suffix = if path.ends_with("/models") {
        format!("/{model_id}:{action}")
    } else if path.ends_with("/v1beta") || path.ends_with("/v1") {
        format!("/models/{model_id}:{action}")
    } else {
        format!("/v1beta/models/{model_id}:{action}")
    };
    Ok(clean.join_path(&suffix)?)
}

/// Resolves a clean base URL and model name into a Gemini `:generateContent` [`CleanUrl`].
pub fn resolve_gemini_generate_content_url(
    base_url: &str,
    model: &str,
) -> Result<CleanUrl, ProtocolError> {
    resolve_gemini_action_url(base_url, model, "generateContent")
}

/// Resolves a clean base URL and model name into a Gemini `:streamGenerateContent` [`CleanUrl`].
///
/// Callers targeting SSE streaming should attach the `alt=sse` query parameter via transport
/// request options rather than embedding query parameters in the base URL.
pub fn resolve_gemini_stream_generate_content_url(
    base_url: &str,
    model: &str,
) -> Result<CleanUrl, ProtocolError> {
    resolve_gemini_action_url(base_url, model, "streamGenerateContent")
}

/// Builds an OpenAI Chat Completions `response_format` JSON Schema object.
#[must_use]
pub fn build_openai_json_schema_response_format(spec: &JsonSchemaSpec) -> Value {
    let mut json_schema = Map::new();
    json_schema.insert("name".to_owned(), Value::String(spec.name.clone()));
    if let Some(desc) = &spec.description {
        json_schema.insert("description".to_owned(), Value::String(desc.clone()));
    }
    json_schema.insert("schema".to_owned(), spec.schema.clone());
    json_schema.insert("strict".to_owned(), Value::Bool(spec.strict));

    json!({
        "type": "json_schema",
        "json_schema": Value::Object(json_schema),
    })
}

/// Builds an OpenAI Chat Completions JSON request body.
#[must_use]
pub fn build_openai_chat_request(req: &ChatCompletionRequest) -> Value {
    let messages: Vec<Value> = req
        .messages
        .iter()
        .map(|msg| {
            let mut obj = Map::new();
            let role = match msg.role {
                ChatRole::System => "system",
                ChatRole::User => "user",
                ChatRole::Assistant => "assistant",
                ChatRole::Tool => "tool",
            };
            obj.insert("role".to_owned(), Value::String(role.to_owned()));

            if msg.role == ChatRole::Assistant
                && msg.content.is_empty()
                && !msg.tool_calls.is_empty()
            {
                obj.insert("content".to_owned(), Value::Null);
            } else {
                obj.insert("content".to_owned(), Value::String(msg.content.clone()));
            }

            if let Some(id) = &msg.tool_call_id {
                obj.insert("tool_call_id".to_owned(), Value::String(id.clone()));
            }
            if msg.role == ChatRole::Tool
                && let Some(name) = &msg.tool_name
            {
                obj.insert("name".to_owned(), Value::String(name.clone()));
            }
            if !msg.tool_calls.is_empty() {
                let calls: Vec<Value> = msg
                    .tool_calls
                    .iter()
                    .enumerate()
                    .map(|(idx, call)| {
                        let args_str = match &call.arguments {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        json!({
                            "id": call.id.clone().unwrap_or_else(|| format!("call_{idx}")),
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": args_str,
                            }
                        })
                    })
                    .collect();
                obj.insert("tool_calls".to_owned(), Value::Array(calls));
            }
            Value::Object(obj)
        })
        .collect();

    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(req.model.clone()));
    body.insert("messages".to_owned(), Value::Array(messages));
    if let Some(temp) = req.temperature {
        body.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens {
        body.insert("max_tokens".to_owned(), json!(max_tokens));
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|tool| {
                let mut fn_obj = Map::new();
                fn_obj.insert("name".to_owned(), Value::String(tool.name.clone()));
                if let Some(desc) = &tool.description {
                    fn_obj.insert("description".to_owned(), Value::String(desc.clone()));
                }
                fn_obj.insert("parameters".to_owned(), tool.parameters.clone());
                json!({
                    "type": "function",
                    "function": Value::Object(fn_obj),
                })
            })
            .collect();
        body.insert("tools".to_owned(), Value::Array(tools));
    }
    if let Some(schema) = &req.response_schema {
        body.insert(
            "response_format".to_owned(),
            build_openai_json_schema_response_format(schema),
        );
    }
    if req.stream {
        body.insert("stream".to_owned(), Value::Bool(true));
    }
    Value::Object(body)
}

/// Builds a Gemini `generationConfig` JSON Schema fragment (`responseMimeType` + schema field).
#[must_use]
pub fn build_gemini_json_schema_config(spec: &JsonSchemaSpec) -> Value {
    let mut cfg = Map::new();
    cfg.insert(
        "responseMimeType".to_owned(),
        Value::String("application/json".to_owned()),
    );
    let key = match spec.gemini_schema_field {
        GeminiSchemaField::ResponseSchema => "responseSchema",
        GeminiSchemaField::ResponseJsonSchema => "responseJsonSchema",
    };
    cfg.insert(key.to_owned(), spec.schema.clone());
    Value::Object(cfg)
}

/// Builds a Gemini `generateContent` / `streamGenerateContent` JSON request body.
#[must_use]
pub fn build_gemini_generate_content_request(req: &ChatCompletionRequest) -> Value {
    let mut system_parts = Vec::new();
    let mut contents = Vec::new();

    for msg in &req.messages {
        match msg.role {
            ChatRole::System => {
                if !msg.content.is_empty() {
                    system_parts.push(json!({ "text": msg.content }));
                }
            }
            ChatRole::User => {
                contents.push(json!({
                    "role": "user",
                    "parts": [{ "text": msg.content }],
                }));
            }
            ChatRole::Assistant => {
                let mut parts = Vec::new();
                if !msg.content.is_empty() {
                    parts.push(json!({ "text": msg.content }));
                }
                for call in &msg.tool_calls {
                    let mut fc = Map::new();
                    if let Some(id) = &call.id {
                        fc.insert("id".to_owned(), Value::String(id.clone()));
                    }
                    fc.insert("name".to_owned(), Value::String(call.name.clone()));
                    fc.insert("args".to_owned(), call.arguments.clone());
                    parts.push(json!({ "functionCall": Value::Object(fc) }));
                }
                contents.push(json!({
                    "role": "model",
                    "parts": parts,
                }));
            }
            ChatRole::Tool => {
                let response_obj = match serde_json::from_str::<Value>(&msg.content) {
                    Ok(Value::Object(map)) => Value::Object(map),
                    Ok(other) => json!({ "result": other }),
                    Err(_) => json!({ "result": msg.content }),
                };
                let mut fr = Map::new();
                if let Some(id) = &msg.tool_call_id {
                    fr.insert("id".to_owned(), Value::String(id.clone()));
                }
                fr.insert(
                    "name".to_owned(),
                    Value::String(msg.tool_name.clone().unwrap_or_default()),
                );
                fr.insert("response".to_owned(), response_obj);
                contents.push(json!({
                    "role": "user",
                    "parts": [{ "functionResponse": Value::Object(fr) }],
                }));
            }
        }
    }

    let mut body = Map::new();
    if !system_parts.is_empty() {
        body.insert(
            "systemInstruction".to_owned(),
            json!({ "parts": system_parts }),
        );
    }
    body.insert("contents".to_owned(), Value::Array(contents));

    if !req.tools.is_empty() {
        let decls: Vec<Value> = req
            .tools
            .iter()
            .map(|tool| {
                let mut decl = Map::new();
                decl.insert("name".to_owned(), Value::String(tool.name.clone()));
                if let Some(desc) = &tool.description {
                    decl.insert("description".to_owned(), Value::String(desc.clone()));
                }
                decl.insert("parameters".to_owned(), tool.parameters.clone());
                Value::Object(decl)
            })
            .collect();
        body.insert(
            "tools".to_owned(),
            json!([{ "functionDeclarations": decls }]),
        );
    }

    let mut gen_cfg = Map::new();
    if let Some(temp) = req.temperature {
        gen_cfg.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens {
        gen_cfg.insert("maxOutputTokens".to_owned(), json!(max_tokens));
    }
    if let Some(schema) = &req.response_schema
        && let Value::Object(schema_cfg) = build_gemini_json_schema_config(schema)
    {
        for (k, v) in schema_cfg {
            gen_cfg.insert(k, v);
        }
    }
    if !gen_cfg.is_empty() {
        body.insert("generationConfig".to_owned(), Value::Object(gen_cfg));
    }

    Value::Object(body)
}

fn extract_openai_content_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => (!text.is_empty()).then(|| text.clone()),
        Value::Object(_) => Some(value.to_string()),
        Value::Array(parts) => {
            let mut combined = String::new();
            for part in parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    combined.push_str(text);
                } else if let Some(text) = part.as_str() {
                    combined.push_str(text);
                }
            }
            (!combined.is_empty()).then_some(combined)
        }
        _ => None,
    }
}

fn parse_openai_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usage")?.as_object()?;
    Some(TokenUsage {
        prompt_tokens: usage.get("prompt_tokens").and_then(Value::as_u64),
        completion_tokens: usage.get("completion_tokens").and_then(Value::as_u64),
        total_tokens: usage.get("total_tokens").and_then(Value::as_u64),
    })
}

fn parse_gemini_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usageMetadata")?.as_object()?;
    Some(TokenUsage {
        prompt_tokens: usage.get("promptTokenCount").and_then(Value::as_u64),
        completion_tokens: usage.get("candidatesTokenCount").and_then(Value::as_u64),
        total_tokens: usage.get("totalTokenCount").and_then(Value::as_u64),
    })
}

fn parse_json_arguments_value(raw: &Value) -> Result<Value, ProtocolError> {
    match raw {
        Value::String(s) => {
            if s.trim().is_empty() {
                Ok(Value::Object(Map::new()))
            } else {
                serde_json::from_str::<Value>(s).map_err(|_| ProtocolError::InvalidToolArguments)
            }
        }
        Value::Null => Ok(Value::Object(Map::new())),
        other => Ok(other.clone()),
    }
}

/// Parses a non-streaming OpenAI Chat Completions JSON response body.
pub fn parse_openai_chat_response(raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;
    let choice = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .ok_or(ProtocolError::EmptyResponse)?;

    let message = choice
        .get("message")
        .ok_or(ProtocolError::MissingField("choices[0].message"))?;

    let text = message.get("content").and_then(extract_openai_content_text);

    let mut tool_calls = Vec::new();
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            let func = call
                .get("function")
                .ok_or(ProtocolError::MissingField("tool_calls[].function"))?;
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(ProtocolError::MissingField("tool_calls[].function.name"))?
                .to_owned();
            let arguments = match func.get("arguments") {
                Some(raw_args) => parse_json_arguments_value(raw_args)?,
                None => Value::Object(Map::new()),
            };
            let id = call
                .get("id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
    }

    if text.is_none() && tool_calls.is_empty() {
        return Err(ProtocolError::EmptyResponse);
    }

    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Ok(ChatCompletionResponse {
        text,
        tool_calls,
        finish_reason,
        usage: parse_openai_usage(&parsed),
    })
}

/// Parses a non-streaming Gemini `generateContent` JSON response body.
pub fn parse_gemini_generate_content_response(
    raw_json: &str,
) -> Result<ChatCompletionResponse, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;
    let candidate = parsed
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .ok_or(ProtocolError::EmptyResponse)?;

    let parts = candidate
        .get("content")
        .and_then(|c| c.get("parts"))
        .and_then(Value::as_array);

    let mut combined_text = String::new();
    let mut tool_calls = Vec::new();

    if let Some(parts) = parts {
        for part in parts {
            let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
            if !is_thought && let Some(text) = part.get("text").and_then(Value::as_str) {
                combined_text.push_str(text);
            }
            if let Some(fc) = part.get("functionCall") {
                let name = fc
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or(ProtocolError::MissingField("functionCall.name"))?
                    .to_owned();
                let id = fc.get("id").and_then(Value::as_str).map(ToOwned::to_owned);
                let arguments = fc
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                });
            }
        }
    }

    let text = (!combined_text.is_empty()).then_some(combined_text);
    if text.is_none() && tool_calls.is_empty() {
        return Err(ProtocolError::EmptyResponse);
    }

    let finish_reason = candidate
        .get("finishReason")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Ok(ChatCompletionResponse {
        text,
        tool_calls,
        finish_reason,
        usage: parse_gemini_usage(&parsed),
    })
}

/// Parses an OpenAI Chat Completions SSE `data:` frame into a [`StreamEvent`].
///
/// Returns `Ok(None)` for keep-alive / metadata frames that carry neither text, tool calls,
/// finish reason, nor usage.
pub fn parse_openai_sse_data(frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError> {
    let payload = match frame {
        SseDataFrame::Done => return Ok(Some(StreamEvent::Done)),
        SseDataFrame::Data(data) => data,
    };
    if payload.trim().is_empty() {
        return Ok(None);
    }

    let parsed: Value = serde_json::from_str(payload).map_err(|_| ProtocolError::InvalidJson)?;
    let usage = parse_openai_usage(&parsed);

    let choice = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first());

    let mut delta = StreamDelta {
        usage,
        ..StreamDelta::default()
    };

    if let Some(choice) = choice {
        delta.finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if let Some(d) = choice.get("delta") {
            if let Some(content) = d.get("content").and_then(extract_openai_content_text) {
                delta.text = content;
            }
            if let Some(calls) = d.get("tool_calls").and_then(Value::as_array) {
                for (fallback_idx, call) in calls.iter().enumerate() {
                    let index = call
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(fallback_idx);
                    let id = call
                        .get("id")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let func = call.get("function");
                    let name = func
                        .and_then(|f| f.get("name"))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let arguments_delta = func
                        .and_then(|f| f.get("arguments"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    delta.tool_calls.push(ToolCallDelta {
                        index,
                        id,
                        name,
                        arguments_delta,
                        arguments_value: None,
                    });
                }
            }
        }
    }

    if delta.text.is_empty()
        && delta.tool_calls.is_empty()
        && delta.finish_reason.is_none()
        && delta.usage.is_none()
    {
        return Ok(None);
    }

    Ok(Some(StreamEvent::Delta(delta)))
}

/// Parses a Gemini `streamGenerateContent` SSE `data:` frame into a [`StreamEvent`].
pub fn parse_gemini_sse_data(frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError> {
    let payload = match frame {
        SseDataFrame::Done => return Ok(Some(StreamEvent::Done)),
        SseDataFrame::Data(data) => data,
    };
    if payload.trim().is_empty() {
        return Ok(None);
    }

    let parsed: Value = serde_json::from_str(payload).map_err(|_| ProtocolError::InvalidJson)?;
    let usage = parse_gemini_usage(&parsed);

    let mut delta = StreamDelta {
        usage,
        ..StreamDelta::default()
    };

    if let Some(candidate) = parsed
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        delta.finish_reason = candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        if let Some(parts) = candidate
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
        {
            let mut next_tool_idx = 0usize;
            for part in parts {
                let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                if !is_thought && let Some(text) = part.get("text").and_then(Value::as_str) {
                    delta.text.push_str(text);
                }
                if let Some(fc) = part.get("functionCall") {
                    let name = fc
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or(ProtocolError::MissingField("functionCall.name"))?
                        .to_owned();
                    let id = fc.get("id").and_then(Value::as_str).map(ToOwned::to_owned);
                    let args = fc
                        .get("args")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(Map::new()));
                    delta.tool_calls.push(ToolCallDelta {
                        index: next_tool_idx,
                        id,
                        name: Some(name),
                        arguments_delta: String::new(),
                        arguments_value: Some(args),
                    });
                    next_tool_idx += 1;
                }
            }
        }
    }

    if delta.text.is_empty()
        && delta.tool_calls.is_empty()
        && delta.finish_reason.is_none()
        && delta.usage.is_none()
    {
        return Ok(None);
    }

    Ok(Some(StreamEvent::Delta(delta)))
}

/// Incremental, zero-I/O Server-Sent Events `data:` frame decoder.
///
/// Correctly handles:
/// - arbitrary byte chunk splits (including mid-UTF-8 multibyte sequences and split `\r\n`),
/// - LF (`\n`), CRLF (`\r\n`), and bare CR (`\r`) line endings,
/// - optional leading UTF-8 BOM,
/// - multi-line `data:` fields joined by `\n`,
/// - `[DONE]` sentinel frames,
/// - bounded per-event memory to guard against unbounded lines without newlines.
///
/// # Examples
///
/// ```
/// use svrkit_client::{SseDataDecoder, SseDataFrame, StreamEvent, parse_openai_sse_data};
///
/// let mut dec = SseDataDecoder::new();
/// let mut frames = dec.push_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r").unwrap();
/// frames.extend(dec.push_bytes(b"\n\r\ndata: [DONE]\r\n\r\n").unwrap());
/// assert_eq!(frames.len(), 2);
/// assert!(matches!(parse_openai_sse_data(&frames[0]).unwrap(), Some(StreamEvent::Delta(_))));
/// assert_eq!(frames[1], SseDataFrame::Done);
/// ```
#[derive(Debug, Clone)]
pub struct SseDataDecoder {
    max_event_bytes: usize,
    line_buf: Vec<u8>,
    event_data: String,
    has_data_field: bool,
    pending_cr: bool,
    seen_first_line: bool,
}

impl Default for SseDataDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl SseDataDecoder {
    /// Creates a decoder with [`DEFAULT_MAX_SSE_EVENT_BYTES`].
    #[must_use]
    pub const fn new() -> Self {
        Self::with_max_event_bytes(DEFAULT_MAX_SSE_EVENT_BYTES)
    }

    /// Creates a decoder enforcing a custom maximum buffered byte count per SSE event.
    #[must_use]
    pub const fn with_max_event_bytes(max_event_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            line_buf: Vec::new(),
            event_data: String::new(),
            has_data_field: false,
            pending_cr: false,
            seen_first_line: false,
        }
    }

    /// Feeds raw bytes from the next network chunk and emits all completed [`SseDataFrame`]s.
    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<SseDataFrame>, ProtocolError> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }

            match byte {
                b'\r' => {
                    self.pending_cr = true;
                    self.process_completed_line(&mut frames)?;
                }
                b'\n' => {
                    self.process_completed_line(&mut frames)?;
                }
                other => {
                    let buffered = self.event_data.len().saturating_add(self.line_buf.len());
                    if buffered >= self.max_event_bytes {
                        return Err(ProtocolError::SseEventTooLarge {
                            max_bytes: self.max_event_bytes,
                        });
                    }
                    self.line_buf.push(other);
                }
            }
        }
        Ok(frames)
    }

    /// Flushes any trailing unterminated line and pending `data:` payload at stream EOF.
    pub fn finish(&mut self) -> Result<Vec<SseDataFrame>, ProtocolError> {
        self.pending_cr = false;
        let mut frames = Vec::new();
        if !self.line_buf.is_empty() {
            self.process_completed_line(&mut frames)?;
        }
        self.flush_event(&mut frames);
        Ok(frames)
    }

    fn process_completed_line(
        &mut self,
        frames: &mut Vec<SseDataFrame>,
    ) -> Result<(), ProtocolError> {
        let raw_line = std::mem::take(&mut self.line_buf);
        let mut line = std::str::from_utf8(&raw_line).map_err(|_| ProtocolError::InvalidUtf8)?;
        if !self.seen_first_line {
            self.seen_first_line = true;
            if let Some(stripped) = line.strip_prefix('\u{feff}') {
                line = stripped;
            }
        }

        if line.is_empty() {
            self.flush_event(frames);
            return Ok(());
        }

        if line.starts_with(':') {
            return Ok(());
        }

        if let Some(after_colon) = line.strip_prefix("data:") {
            let value = after_colon.strip_prefix(' ').unwrap_or(after_colon);
            let extra = usize::from(self.has_data_field) + value.len();
            if self.event_data.len().saturating_add(extra) > self.max_event_bytes {
                return Err(ProtocolError::SseEventTooLarge {
                    max_bytes: self.max_event_bytes,
                });
            }
            if self.has_data_field {
                self.event_data.push('\n');
            }
            self.event_data.push_str(value);
            self.has_data_field = true;
        } else if line == "data" {
            let extra = usize::from(self.has_data_field);
            if self.event_data.len().saturating_add(extra) > self.max_event_bytes {
                return Err(ProtocolError::SseEventTooLarge {
                    max_bytes: self.max_event_bytes,
                });
            }
            if self.has_data_field {
                self.event_data.push('\n');
            }
            self.has_data_field = true;
        }

        Ok(())
    }

    fn flush_event(&mut self, frames: &mut Vec<SseDataFrame>) {
        if !self.has_data_field {
            return;
        }
        self.has_data_field = false;
        let payload = std::mem::take(&mut self.event_data);
        if payload.trim() == "[DONE]" {
            frames.push(SseDataFrame::Done);
        } else {
            frames.push(SseDataFrame::Data(payload));
        }
    }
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
            });
        }
        Ok(calls)
    }
}

#[cfg(test)]
mod tests {
    use super::super::model::{ChatMessage, ToolDefinition};
    use super::*;

    #[test]
    fn sse_decoder_handles_cross_chunk_utf8_crlf_multiline_comments_bom_and_done() {
        let raw = "\u{feff}: keep-alive comment\r\nevent: message\r\ndata: {\"part\": \"你好🚀\"}\r\ndata: {\"line\": 2}\r\n\r\ndata:[DONE]\r\n\r\n";
        let bytes = raw.as_bytes();

        // Feed 1 byte at a time to stress cross-chunk UTF-8 and split CRLF!
        let mut decoder = SseDataDecoder::new();
        let mut all = Vec::new();
        for b in bytes {
            all.extend(decoder.push_bytes(&[*b]).expect("byte decode"));
        }
        all.extend(decoder.finish().expect("finish"));

        assert_eq!(
            all,
            vec![
                SseDataFrame::Data("{\"part\": \"你好🚀\"}\n{\"line\": 2}".to_owned()),
                SseDataFrame::Done,
            ]
        );
    }

    #[test]
    fn sse_decoder_enforces_utf8_and_event_size_bounds_and_flushes_eof_without_trailing_newline() {
        let mut bad_utf8 = SseDataDecoder::new();
        assert_eq!(
            bad_utf8.push_bytes(b"data: \xff\xfe\n"),
            Err(ProtocolError::InvalidUtf8)
        );

        let mut bounded = SseDataDecoder::with_max_event_bytes(16);
        assert_eq!(
            bounded.push_bytes(b"data: 0123456789abcdef0123\n"),
            Err(ProtocolError::SseEventTooLarge { max_bytes: 16 })
        );

        let mut eof_flush = SseDataDecoder::new();
        assert!(
            eof_flush
                .push_bytes(b"data: {\"eof\":true}")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            eof_flush.finish().unwrap(),
            vec![SseDataFrame::Data("{\"eof\":true}".to_owned())]
        );
    }

    #[test]
    fn openai_request_response_schema_tool_calls_and_streaming_round_trip() {
        let schema = JsonSchemaSpec::new(
            "weather_reply",
            json!({
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"],
                "additionalProperties": false
            }),
        )
        .with_description("Structured weather summary");

        let req = ChatCompletionRequest::new(
            "gpt-test",
            vec![
                ChatMessage::system("Be concise."),
                ChatMessage::user("Weather in Paris?"),
            ],
        )
        .with_temperature(0.2)
        .with_max_tokens(256)
        .with_tools(vec![ToolDefinition {
            name: "lookup_weather".to_owned(),
            description: Some("Lookup weather by city".to_owned()),
            parameters: json!({"type": "object", "properties": {"city": {"type": "string"}}}),
        }])
        .with_response_schema(schema)
        .with_stream(true);

        let payload = build_openai_chat_request(&req);
        assert_eq!(payload["model"], "gpt-test");
        assert_eq!(payload["stream"], true);
        assert_eq!(payload["response_format"]["type"], "json_schema");
        assert_eq!(
            payload["response_format"]["json_schema"]["name"],
            "weather_reply"
        );
        assert_eq!(payload["response_format"]["json_schema"]["strict"], true);
        assert_eq!(payload["tools"][0]["function"]["name"], "lookup_weather");

        // Tool-call-only response (content: null)
        let tool_resp = json!({
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "lookup_weather",
                            "arguments": "{\"city\":\"Paris\"}"
                        }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
        })
        .to_string();

        let parsed = parse_openai_chat_response(&tool_resp).expect("tool call response");
        assert_eq!(parsed.text, None);
        assert_eq!(parsed.finish_reason.as_deref(), Some("tool_calls"));
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].id.as_deref(), Some("call_1"));
        assert_eq!(parsed.tool_calls[0].name, "lookup_weather");
        assert_eq!(parsed.tool_calls[0].arguments, json!({"city": "Paris"}));
        assert_eq!(parsed.usage.as_ref().and_then(|u| u.total_tokens), Some(15));

        // Streaming tool call assembly
        let frames = [
            SseDataFrame::Data(
                json!({
                    "choices": [{
                        "delta": {
                            "tool_calls": [{
                                "index": 0,
                                "id": "call_stream_1",
                                "function": { "name": "lookup_weather", "arguments": "{\"ci" }
                            }]
                        }
                    }]
                })
                .to_string(),
            ),
            SseDataFrame::Data(
                json!({
                    "choices": [{
                        "delta": {
                            "tool_calls": [{
                                "index": 0,
                                "function": { "arguments": "ty\":\"Paris\"}" }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }]
                })
                .to_string(),
            ),
            SseDataFrame::Done,
        ];

        let mut acc = ToolCallAccumulator::new();
        let mut saw_done = false;
        for frame in &frames {
            match parse_openai_sse_data(frame).expect("sse parse") {
                Some(StreamEvent::Delta(delta)) => {
                    for tc in delta.tool_calls {
                        acc.push(tc);
                    }
                }
                Some(StreamEvent::Done) => saw_done = true,
                None => {}
            }
        }
        assert!(saw_done);
        let assembled = acc.finish().expect("assembled calls");
        assert_eq!(assembled.len(), 1);
        assert_eq!(assembled[0].id.as_deref(), Some("call_stream_1"));
        assert_eq!(assembled[0].arguments, json!({"city": "Paris"}));
    }

    #[test]
    fn gemini_url_request_response_schema_tool_calls_and_streaming_round_trip() {
        let gen_url = resolve_gemini_generate_content_url(
            "https://generativelanguage.googleapis.com",
            "gemini-2.0-flash",
        )
        .expect("gemini generate url");
        assert_eq!(
            gen_url.as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        );

        let stream_url = resolve_gemini_stream_generate_content_url(
            "https://generativelanguage.googleapis.com/v1beta/",
            "models/gemini-2.0-flash",
        )
        .expect("gemini stream url");
        assert_eq!(
            stream_url.as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:streamGenerateContent"
        );

        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://generativelanguage.googleapis.com",
                "../evil"
            ),
            Err(ProtocolError::InvalidModel)
        );

        let schema = JsonSchemaSpec::new(
            "summary",
            json!({ "type": "OBJECT", "properties": { "ok": { "type": "BOOLEAN" } } }),
        )
        .with_gemini_schema_field(GeminiSchemaField::ResponseJsonSchema);

        let req = ChatCompletionRequest::new(
            "gemini-2.0-flash",
            vec![
                ChatMessage::system("System rule"),
                ChatMessage::user("Hi"),
                ChatMessage::assistant_tool_calls(
                    "",
                    vec![ToolCall {
                        id: None,
                        name: "get_time".to_owned(),
                        arguments: json!({"tz": "UTC"}),
                    }],
                ),
                ChatMessage::tool_result("call_1", "get_time", r#"{"iso":"2026-01-01T00:00:00Z"}"#),
            ],
        )
        .with_max_tokens(128)
        .with_response_schema(schema);

        let body = build_gemini_generate_content_request(&req);
        assert_eq!(body["systemInstruction"]["parts"][0]["text"], "System rule");
        assert_eq!(body["contents"].as_array().unwrap().len(), 3);
        assert_eq!(body["contents"][1]["role"], "model");
        assert_eq!(
            body["contents"][1]["parts"][0]["functionCall"]["name"],
            "get_time"
        );
        assert_eq!(
            body["contents"][2]["parts"][0]["functionResponse"]["response"]["iso"],
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(
            body["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert!(body["generationConfig"]["responseJsonSchema"].is_object());

        // Response with fenced JSON & functionCall
        let raw_resp = json!({
            "candidates": [{
                "finishReason": "STOP",
                "content": {
                    "role": "model",
                    "parts": [
                        { "text": "internal thought", "thought": true },
                        { "text": "```json\r\n{\"ok\":true}\r\n```" },
                        { "functionCall": { "name": "notify", "args": { "level": "info" } } }
                    ]
                }
            }],
            "usageMetadata": {
                "promptTokenCount": 8,
                "candidatesTokenCount": 12,
                "totalTokenCount": 20
            }
        })
        .to_string();

        let parsed = parse_gemini_generate_content_response(&raw_resp).expect("gemini response");
        assert_eq!(parsed.stripped_json_text(), Some("{\"ok\":true}"));
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].name, "notify");
        assert_eq!(parsed.tool_calls[0].arguments, json!({"level": "info"}));
        assert_eq!(parsed.usage.as_ref().and_then(|u| u.total_tokens), Some(20));

        // Streaming chunk
        let sse_event = parse_gemini_sse_data(&SseDataFrame::Data(raw_resp))
            .expect("gemini sse")
            .expect("delta");
        match sse_event {
            StreamEvent::Delta(delta) => {
                assert_eq!(strip_json_fence(&delta.text), "{\"ok\":true}");
                assert_eq!(delta.tool_calls.len(), 1);
                assert_eq!(delta.tool_calls[0].name.as_deref(), Some("notify"));
            }
            StreamEvent::Done => panic!("expected delta"),
        }
    }
}

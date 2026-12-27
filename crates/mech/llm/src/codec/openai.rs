//! Pure OpenAI Chat Completions wire protocol codec, stateful stream decoder, builders,
//! parsers, and URL resolution.

use serde_json::{Map, Value, json};
use svrkit_http::{HttpBaseUrl, HttpBaseUrlError};

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, ContentPart, FinishReason,
    JsonSchemaSpec, LlmProvider, ProtocolError, StreamDelta, StreamEvent, TokenUsage, ToolCall,
    ToolCallDelta, ToolChoice,
};
use crate::codec::{LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
use crate::sse::SseDataFrame;

/// Built-in [`LlmWireCodec`] for OpenAI Chat Completions (`/chat/completions`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenAiChatCodec {
    auth_scheme: Option<ProviderAuthScheme>,
}

impl OpenAiChatCodec {
    /// Creates an OpenAI Chat Completions codec using `Authorization: Bearer`.
    #[must_use]
    pub const fn new() -> Self {
        Self { auth_scheme: None }
    }

    /// Overrides the HTTP authentication header scheme (e.g. `SecretHeader("api-key")` for Azure).
    #[must_use]
    pub const fn with_auth_scheme(mut self, scheme: ProviderAuthScheme) -> Self {
        self.auth_scheme = Some(scheme);
        self
    }

    const fn effective_auth(&self) -> ProviderAuthScheme {
        match self.auth_scheme {
            Some(scheme) => scheme,
            None => ProviderAuthScheme::Bearer,
        }
    }
}

/// Stateful per-stream SSE decoder for OpenAI Chat Completions.
#[derive(Debug, Default, Clone)]
pub struct OpenAiChatStreamDecoder {
    done: bool,
}

impl OpenAiChatStreamDecoder {
    /// Creates a new [`OpenAiChatStreamDecoder`].
    #[must_use]
    pub const fn new() -> Self {
        Self { done: false }
    }
}

impl LlmStreamDecoder for OpenAiChatStreamDecoder {
    fn decode_frame(
        &mut self,
        frame: &SseDataFrame,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), ProtocolError> {
        if self.done {
            return Ok(());
        }
        if let Some(event) = parse_openai_sse_data(frame)? {
            if matches!(event, StreamEvent::Done) {
                self.done = true;
            }
            out.push(event);
        }
        Ok(())
    }
}

impl LlmWireCodec for OpenAiChatCodec {
    fn provider_name(&self) -> &'static str {
        "openai_chat"
    }

    fn provider_kind(&self) -> LlmProvider {
        LlmProvider::OpenAiChat
    }

    fn resolve_client_endpoint(
        &self,
        base_url: &HttpBaseUrl,
    ) -> Result<HttpBaseUrl, ProtocolError> {
        Ok(resolve_openai_chat_completions_base_url(base_url)?)
    }

    fn prepare_request(
        &self,
        base_url: &HttpBaseUrl,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> Result<PreparedProviderRequest, ProtocolError> {
        let url = resolve_openai_chat_completions_base_url(base_url)?;
        Ok(PreparedProviderRequest::new(
            url,
            self.effective_auth(),
            build_openai_chat_request_with_stream(request, stream),
        ))
    }

    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
        parse_openai_chat_response(raw_json)
    }

    fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder> {
        Box::new(OpenAiChatStreamDecoder::new())
    }
}

fn resolve_openai_chat_completions_base_url(
    base_url: &HttpBaseUrl,
) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    if base_url.path().ends_with("/chat/completions") {
        Ok(base_url.clone())
    } else {
        base_url.join_path("/chat/completions")
    }
}

/// Resolves a clean base URL into an OpenAI-compatible `/chat/completions` [`HttpBaseUrl`].
pub fn resolve_openai_chat_completions_url(
    base_url: &str,
) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    let clean = HttpBaseUrl::parse(base_url.trim())?;
    resolve_openai_chat_completions_base_url(&clean)
}

/// Builds an OpenAI Chat Completions `response_format` JSON Schema object.
#[must_use]
pub fn build_openai_json_schema_response_format(spec: &JsonSchemaSpec) -> Value {
    let mut json_schema = Map::new();
    json_schema.insert("name".to_owned(), Value::String(spec.name().to_owned()));
    if let Some(desc) = spec.description() {
        json_schema.insert("description".to_owned(), Value::String(desc.to_owned()));
    }
    json_schema.insert("schema".to_owned(), spec.schema().clone());
    json_schema.insert("strict".to_owned(), Value::Bool(spec.is_strict()));

    json!({
        "type": "json_schema",
        "json_schema": Value::Object(json_schema),
    })
}

/// Builds an OpenAI Chat Completions JSON request body.
///
/// Emits `"max_completion_tokens"` (rather than deprecated `"max_tokens"`) and automatically
/// attaches `"stream_options": { "include_usage": true }` whenever streaming is enabled.
#[must_use]
pub fn build_openai_chat_request(req: &ChatCompletionRequest) -> Value {
    build_openai_chat_request_with_stream(req, req.is_stream())
}

fn build_openai_chat_request_with_stream(req: &ChatCompletionRequest, stream: bool) -> Value {
    let messages: Vec<Value> = req
        .messages()
        .iter()
        .map(|msg| {
            let mut obj = Map::new();
            let role = match msg.role() {
                ChatRole::System => "system",
                ChatRole::User => "user",
                ChatRole::Assistant => "assistant",
                ChatRole::Tool => "tool",
            };
            obj.insert("role".to_owned(), Value::String(role.to_owned()));

            if !msg.parts().is_empty() {
                let mut encoded_parts = Vec::with_capacity(msg.parts().len() + 1);
                if !msg.content().is_empty() {
                    encoded_parts.push(json!({ "type": "text", "text": msg.content() }));
                }
                for part in msg.parts() {
                    encoded_parts.push(match part {
                        ContentPart::Text { text } => json!({ "type": "text", "text": text }),
                        ContentPart::ImageUrl { url, detail } => {
                            let mut img = Map::new();
                            img.insert("url".to_owned(), Value::String(url.clone()));
                            if let Some(d) = detail {
                                img.insert("detail".to_owned(), Value::String(d.clone()));
                            }
                            json!({ "type": "image_url", "image_url": Value::Object(img) })
                        }
                        ContentPart::InlineData {
                            mime_type,
                            data_base64,
                        } => {
                            let data_uri = format!("data:{mime_type};base64,{data_base64}");
                            json!({ "type": "image_url", "image_url": { "url": data_uri } })
                        }
                    });
                }
                obj.insert("content".to_owned(), Value::Array(encoded_parts));
            } else if msg.role() == ChatRole::Assistant
                && msg.content().is_empty()
                && !msg.tool_calls().is_empty()
            {
                obj.insert("content".to_owned(), Value::Null);
            } else {
                obj.insert("content".to_owned(), Value::String(msg.content().to_owned()));
            }

            if let Some(id) = msg.tool_call_id() {
                obj.insert("tool_call_id".to_owned(), Value::String(id.to_owned()));
            }
            if msg.role() == ChatRole::Tool
                && let Some(name) = msg.tool_name()
            {
                obj.insert("name".to_owned(), Value::String(name.to_owned()));
            }
            if !msg.tool_calls().is_empty() {
                let calls: Vec<Value> = msg
                    .tool_calls()
                    .iter()
                    .enumerate()
                    .map(|(idx, call)| {
                        let args_str = match call.arguments() {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        json!({
                            "id": call.id().map(ToOwned::to_owned).unwrap_or_else(|| format!("call_{idx}")),
                            "type": "function",
                            "function": {
                                "name": call.name(),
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
    body.insert("model".to_owned(), Value::String(req.model().to_owned()));
    body.insert("messages".to_owned(), Value::Array(messages));
    if let Some(temp) = req.temperature() {
        body.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens() {
        body.insert("max_completion_tokens".to_owned(), json!(max_tokens));
    }
    if let Some(effort) = req.reasoning_effort() {
        body.insert(
            "reasoning_effort".to_owned(),
            Value::String(effort.as_str().to_owned()),
        );
    }
    if !req.tools().is_empty() {
        let tools: Vec<Value> = req
            .tools()
            .iter()
            .map(|tool| {
                let mut fn_obj = Map::new();
                fn_obj.insert("name".to_owned(), Value::String(tool.name().to_owned()));
                if let Some(desc) = tool.description() {
                    fn_obj.insert("description".to_owned(), Value::String(desc.to_owned()));
                }
                fn_obj.insert("parameters".to_owned(), tool.parameters().clone());
                json!({
                    "type": "function",
                    "function": Value::Object(fn_obj),
                })
            })
            .collect();
        body.insert("tools".to_owned(), Value::Array(tools));
    }
    if let Some(choice) = req.tool_choice() {
        let wire_choice = match choice {
            ToolChoice::Auto => Value::String("auto".to_owned()),
            ToolChoice::None => Value::String("none".to_owned()),
            ToolChoice::Required => Value::String("required".to_owned()),
            ToolChoice::Named(name) => json!({
                "type": "function",
                "function": { "name": name },
            }),
        };
        body.insert("tool_choice".to_owned(), wire_choice);
    }
    if let Some(schema) = req.response_schema() {
        body.insert(
            "response_format".to_owned(),
            build_openai_json_schema_response_format(schema),
        );
    }
    if stream {
        body.insert("stream".to_owned(), Value::Bool(true));
        body.insert(
            "stream_options".to_owned(),
            json!({ "include_usage": true }),
        );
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
    let mut out = TokenUsage::new();
    if let Some(v) = usage.get("prompt_tokens").and_then(Value::as_u64) {
        out = out.with_prompt_tokens(v);
    }
    if let Some(v) = usage.get("completion_tokens").and_then(Value::as_u64) {
        out = out.with_completion_tokens(v);
    }
    if let Some(v) = usage.get("total_tokens").and_then(Value::as_u64) {
        out = out.with_total_tokens(v);
    }
    if let Some(v) = usage
        .get("prompt_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
    {
        out = out.with_cached_tokens(v);
    }
    if let Some(v) = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
    {
        out = out.with_reasoning_tokens(v);
    }
    Some(out)
}

pub(crate) fn parse_json_arguments_value(raw: &Value) -> Result<Value, ProtocolError> {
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
///
/// When `content` is empty or `null` and no `tool_calls` were emitted, returns a valid
/// [`ChatCompletionResponse`] carrying the reported [`FinishReason`] (e.g., `Length`,
/// `ContentFilter`, `Stop`) instead of failing with [`ProtocolError::EmptyResponse`].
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
            let mut tc = ToolCall::new(name, arguments);
            if let Some(id) = call.get("id").and_then(Value::as_str) {
                tc = tc.with_id(id);
            }
            tool_calls.push(tc);
        }
    }

    let finish_reason = choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(FinishReason::from_wire);

    if text.is_none() && tool_calls.is_empty() && finish_reason.is_none() {
        return Err(ProtocolError::EmptyResponse);
    }

    Ok(ChatCompletionResponse::new()
        .with_text(text)
        .with_tool_calls(tool_calls)
        .with_finish_reason(finish_reason)
        .with_usage(parse_openai_usage(&parsed)))
}

/// Parses an OpenAI Chat Completions SSE `data:` frame into a [`StreamEvent`].
///
/// Returns `Ok(None)` for keep-alive / metadata frames that carry neither text, tool calls,
/// finish reason, nor usage.
pub fn parse_openai_sse_data(frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError> {
    let payload = match frame {
        SseDataFrame::Done => return Ok(Some(StreamEvent::Done)),
        SseDataFrame::Event { data, .. } => data,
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

    let mut delta = StreamDelta::new().with_usage(usage);

    if let Some(choice) = choice {
        let finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(FinishReason::from_wire);
        delta = delta.with_finish_reason(finish_reason);

        if let Some(d) = choice.get("delta") {
            if let Some(content) = d.get("content").and_then(extract_openai_content_text) {
                delta = delta.with_text(content);
            }
            if let Some(calls) = d.get("tool_calls").and_then(Value::as_array) {
                for (fallback_idx, call) in calls.iter().enumerate() {
                    let index = call
                        .get("index")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok())
                        .unwrap_or(fallback_idx);
                    let mut tc_delta = ToolCallDelta::new(index);
                    if let Some(id) = call.get("id").and_then(Value::as_str) {
                        tc_delta = tc_delta.with_id(id);
                    }
                    if let Some(func) = call.get("function") {
                        if let Some(name) = func.get("name").and_then(Value::as_str) {
                            tc_delta = tc_delta.with_name(name);
                        }
                        if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                            tc_delta = tc_delta.with_arguments_delta(args);
                        }
                    }
                    delta.push_tool_call(tc_delta);
                }
            }
        }
    }

    if delta.is_empty() {
        return Ok(None);
    }

    Ok(Some(StreamEvent::Delta(delta)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, ReasoningEffort, ToolCallAccumulator, ToolDefinition};

    #[test]
    fn openai_url_resolution_normalizes_and_rejects_invalid_inputs() -> Result<(), HttpBaseUrlError>
    {
        assert_eq!(
            resolve_openai_chat_completions_url("https://api.example.com/v1/")?.as_str(),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            resolve_openai_chat_completions_url("http://127.0.0.1:8080/v1/chat/completions/")?
                .as_str(),
            "http://127.0.0.1:8080/v1/chat/completions"
        );
        assert_eq!(
            resolve_openai_chat_completions_url("ftp://api.example.com"),
            Err(HttpBaseUrlError::UnsupportedScheme)
        );
        assert_eq!(
            resolve_openai_chat_completions_url("https:///only-path"),
            Err(HttpBaseUrlError::MissingHost)
        );
        Ok(())
    }

    #[test]
    fn openai_emits_max_completion_tokens_stream_options_and_empty_finish_reason_responses()
    -> Result<(), ProtocolError> {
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
        .with_reasoning_effort(ReasoningEffort::Medium)
        .with_tools(vec![
            ToolDefinition::new(
                "lookup_weather",
                json!({"type": "object", "properties": {"city": {"type": "string"}}}),
            )
            .with_description("Lookup weather by city"),
        ])
        .with_tool_choice(ToolChoice::None)
        .with_response_schema(schema)
        .with_stream(true);

        let payload = build_openai_chat_request(&req);
        assert_eq!(payload.get("model"), Some(&json!("gpt-test")));
        assert_eq!(payload.get("max_completion_tokens"), Some(&json!(256)));
        assert_eq!(payload.get("max_tokens"), None);
        assert_eq!(payload.get("stream"), Some(&json!(true)));
        assert_eq!(
            payload.get("stream_options"),
            Some(&json!({ "include_usage": true }))
        );
        assert_eq!(payload.get("reasoning_effort"), Some(&json!("medium")));
        assert_eq!(payload.get("tool_choice"), Some(&json!("none")));

        // Empty/null content with valid finish_reason must NOT throw EmptyResponse!
        for (wire, expected) in [
            ("length", FinishReason::Length),
            ("content_filter", FinishReason::ContentFilter),
            ("stop", FinishReason::Stop),
        ] {
            let raw = json!({
                "choices": [{
                    "finish_reason": wire,
                    "message": { "role": "assistant", "content": null }
                }]
            })
            .to_string();
            let parsed = parse_openai_chat_response(&raw)?;
            assert_eq!(parsed.text(), None);
            assert!(parsed.tool_calls().is_empty());
            assert_eq!(parsed.finish_reason(), Some(&expected));
        }

        // Empty content with NO finish_reason still returns EmptyResponse
        let no_reason = json!({
            "choices": [{ "message": { "role": "assistant", "content": "" } }]
        })
        .to_string();
        assert_eq!(
            parse_openai_chat_response(&no_reason),
            Err(ProtocolError::EmptyResponse)
        );

        // Stateful stream decoder stitches tool calls and records usage
        let frames = [
            SseDataFrame::data(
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
            SseDataFrame::data(
                json!({
                    "choices": [{
                        "delta": {
                            "tool_calls": [{
                                "index": 0,
                                "function": { "arguments": "ty\":\"Paris\"}" }
                            }]
                        },
                        "finish_reason": "tool_calls"
                    }],
                    "usage": {
                        "prompt_tokens": 10,
                        "completion_tokens": 5,
                        "total_tokens": 15
                    }
                })
                .to_string(),
            ),
            SseDataFrame::Done,
        ];

        let mut decoder = OpenAiChatStreamDecoder::new();
        let mut events = Vec::new();
        for frame in &frames {
            decoder.decode_frame(frame, &mut events)?;
        }

        let mut acc = ToolCallAccumulator::new();
        let mut saw_done = false;
        let mut saw_usage = None;
        for ev in events {
            match ev {
                StreamEvent::Delta(delta) => {
                    if let Some(u) = delta.usage() {
                        saw_usage = Some(u.clone());
                    }
                    for tc in delta.tool_calls() {
                        acc.push(tc.clone())?;
                    }
                }
                StreamEvent::Done => saw_done = true,
            }
        }
        assert!(saw_done);
        assert_eq!(saw_usage.and_then(|u| u.total_tokens()), Some(15));
        let assembled = acc.finish()?;
        let first = assembled
            .first()
            .ok_or(ProtocolError::MissingField("assembled[0]"))?;
        assert_eq!(first.id(), Some("call_stream_1"));
        assert_eq!(first.arguments(), &json!({"city": "Paris"}));
        Ok(())
    }
}

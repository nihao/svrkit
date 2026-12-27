//! Pure Anthropic Claude Messages API (`/v1/messages`) wire protocol codec, stateful SSE stream
//! decoder, request/response builders, and URL resolution.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use svrkit_http::{HttpBaseUrl, HttpBaseUrlError};

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, ContentPart, FinishReason,
    LlmProvider, ProtocolError, StreamDelta, StreamEvent, TokenUsage, ToolCall, ToolCallDelta,
    ToolChoice,
};
use crate::codec::{LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
use crate::sse::SseDataFrame;

/// Default `anthropic-version` HTTP header sent by [`AnthropicCodec`].
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
/// Default `max_tokens` sent when [`ChatCompletionRequest::max_tokens`] is unset (Anthropic
/// requires `max_tokens` on every `/v1/messages` request).
pub const DEFAULT_ANTHROPIC_MAX_TOKENS: u32 = 4096;

/// Built-in [`LlmWireCodec`] for Anthropic Claude Messages (`/v1/messages`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnthropicCodec {
    auth_scheme: ProviderAuthScheme,
    api_version: String,
    default_max_tokens: u32,
}

impl Default for AnthropicCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl AnthropicCodec {
    /// Creates an Anthropic Messages codec using `x-api-key` and `anthropic-version: 2023-06-01`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            auth_scheme: ProviderAuthScheme::SecretHeader("x-api-key"),
            api_version: DEFAULT_ANTHROPIC_VERSION.to_owned(),
            default_max_tokens: DEFAULT_ANTHROPIC_MAX_TOKENS,
        }
    }

    /// Overrides the HTTP authentication header scheme.
    #[must_use]
    pub const fn with_auth_scheme(mut self, scheme: ProviderAuthScheme) -> Self {
        self.auth_scheme = scheme;
        self
    }

    /// Overrides the `anthropic-version` request header.
    #[must_use]
    pub fn with_api_version(mut self, version: impl Into<String>) -> Self {
        self.api_version = version.into();
        self
    }

    /// Overrides the fallback `max_tokens` emitted when the request omits `max_tokens`.
    #[must_use]
    pub const fn with_default_max_tokens(mut self, max_tokens: u32) -> Self {
        self.default_max_tokens = max_tokens;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveBlockKind {
    Text,
    Thinking,
    ToolUse { tool_slot_idx: usize },
}

/// Stateful per-stream SSE decoder for the Anthropic Claude Messages API.
///
/// Tracks `message_start` input/cached token usage and maps Anthropic `content_block_start`
/// block indices to text, thinking, or monotonic `tool_use` slot indices across
/// `content_block_delta`, `content_block_stop`, `message_delta`, and `message_stop`.
#[derive(Debug, Default, Clone)]
pub struct AnthropicStreamDecoder {
    input_tokens: Option<u64>,
    cached_tokens: Option<u64>,
    active_blocks: BTreeMap<usize, ActiveBlockKind>,
    next_tool_idx: usize,
    emitted_done: bool,
}

impl AnthropicStreamDecoder {
    /// Creates a new [`AnthropicStreamDecoder`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            input_tokens: None,
            cached_tokens: None,
            active_blocks: BTreeMap::new(),
            next_tool_idx: 0,
            emitted_done: false,
        }
    }
}

impl LlmStreamDecoder for AnthropicStreamDecoder {
    fn decode_frame(
        &mut self,
        frame: &SseDataFrame,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), ProtocolError> {
        if self.emitted_done {
            return Ok(());
        }
        let (event_name, payload) = match frame {
            SseDataFrame::Done => {
                self.emitted_done = true;
                out.push(StreamEvent::Done);
                return Ok(());
            }
            SseDataFrame::Event { event, data } => (event.as_deref(), data.as_str()),
        };

        if payload.trim().is_empty() {
            return Ok(());
        }
        let parsed: Value =
            serde_json::from_str(payload).map_err(|_| ProtocolError::InvalidJson)?;
        let kind = event_name
            .or_else(|| parsed.get("type").and_then(Value::as_str))
            .unwrap_or("");

        match kind {
            "message_start" => {
                if let Some(usage) = parsed.get("message").and_then(|m| m.get("usage")) {
                    self.input_tokens = usage.get("input_tokens").and_then(Value::as_u64);
                    self.cached_tokens =
                        usage.get("cache_read_input_tokens").and_then(Value::as_u64);
                }
            }
            "content_block_start" => {
                let block_idx = parsed
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0);
                if let Some(cb) = parsed.get("content_block") {
                    match cb.get("type").and_then(Value::as_str) {
                        Some("text") => {
                            self.active_blocks.insert(block_idx, ActiveBlockKind::Text);
                            if let Some(text) = cb.get("text").and_then(Value::as_str)
                                && !text.is_empty()
                            {
                                out.push(StreamEvent::Delta(StreamDelta::new().with_text(text)));
                            }
                        }
                        Some("tool_use") => {
                            let tool_slot_idx = self.next_tool_idx;
                            self.next_tool_idx = self.next_tool_idx.saturating_add(1);
                            self.active_blocks
                                .insert(block_idx, ActiveBlockKind::ToolUse { tool_slot_idx });
                            let mut tc = ToolCallDelta::new(tool_slot_idx);
                            if let Some(id) = cb.get("id").and_then(Value::as_str) {
                                tc = tc.with_id(id);
                            }
                            if let Some(name) = cb.get("name").and_then(Value::as_str) {
                                tc = tc.with_name(name);
                            }
                            let mut delta = StreamDelta::new();
                            delta.push_tool_call(tc);
                            out.push(StreamEvent::Delta(delta));
                        }
                        Some("thinking" | "redacted_thinking") => {
                            self.active_blocks
                                .insert(block_idx, ActiveBlockKind::Thinking);
                        }
                        _ => {}
                    }
                }
            }
            "content_block_delta" => {
                let block_idx = parsed
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0);
                if let Some(d) = parsed.get("delta") {
                    match d.get("type").and_then(Value::as_str) {
                        Some("text_delta") => {
                            if let Some(text) = d.get("text").and_then(Value::as_str)
                                && !text.is_empty()
                            {
                                out.push(StreamEvent::Delta(StreamDelta::new().with_text(text)));
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(partial) = d.get("partial_json").and_then(Value::as_str)
                                && !partial.is_empty()
                            {
                                let tool_slot_idx = match self.active_blocks.get(&block_idx) {
                                    Some(ActiveBlockKind::ToolUse { tool_slot_idx }) => {
                                        *tool_slot_idx
                                    }
                                    _ => {
                                        let slot = self.next_tool_idx;
                                        self.next_tool_idx = self.next_tool_idx.saturating_add(1);
                                        self.active_blocks.insert(
                                            block_idx,
                                            ActiveBlockKind::ToolUse {
                                                tool_slot_idx: slot,
                                            },
                                        );
                                        slot
                                    }
                                };
                                let mut delta = StreamDelta::new();
                                delta.push_tool_call(
                                    ToolCallDelta::new(tool_slot_idx).with_arguments_delta(partial),
                                );
                                out.push(StreamEvent::Delta(delta));
                            }
                        }
                        _ => {}
                    }
                }
            }
            "content_block_stop" => {
                if let Some(block_idx) = parsed
                    .get("index")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                {
                    self.active_blocks.remove(&block_idx);
                }
            }
            "message_delta" => {
                let finish_reason = parsed
                    .get("delta")
                    .and_then(|d| d.get("stop_reason"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(FinishReason::from_wire);

                let output_tokens = parsed
                    .get("usage")
                    .and_then(|u| u.get("output_tokens"))
                    .and_then(Value::as_u64);

                let usage = if self.input_tokens.is_some()
                    || output_tokens.is_some()
                    || self.cached_tokens.is_some()
                {
                    let mut u = TokenUsage::new();
                    if let Some(inp) = self.input_tokens {
                        u = u.with_prompt_tokens(inp);
                    }
                    if let Some(out_tok) = output_tokens {
                        u = u.with_completion_tokens(out_tok);
                    }
                    if let (Some(inp), Some(out_tok)) = (self.input_tokens, output_tokens) {
                        u = u.with_total_tokens(inp.saturating_add(out_tok));
                    }
                    if let Some(cached) = self.cached_tokens {
                        u = u.with_cached_tokens(cached);
                    }
                    Some(u)
                } else {
                    None
                };

                let delta = StreamDelta::new()
                    .with_finish_reason(finish_reason)
                    .with_usage(usage);
                if !delta.is_empty() {
                    out.push(StreamEvent::Delta(delta));
                }
            }
            "message_stop" => {
                self.emitted_done = true;
                out.push(StreamEvent::Done);
            }
            "error" => {
                return Err(ProtocolError::UpstreamStreamError);
            }
            _ => {}
        }

        Ok(())
    }
}

impl LlmWireCodec for AnthropicCodec {
    fn provider_name(&self) -> &'static str {
        "anthropic"
    }

    fn provider_kind(&self) -> LlmProvider {
        LlmProvider::Anthropic
    }

    fn resolve_client_endpoint(
        &self,
        base_url: &HttpBaseUrl,
    ) -> Result<HttpBaseUrl, ProtocolError> {
        Ok(resolve_anthropic_messages_base_url(base_url)?)
    }

    fn prepare_request(
        &self,
        base_url: &HttpBaseUrl,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> Result<PreparedProviderRequest, ProtocolError> {
        let url = resolve_anthropic_messages_base_url(base_url)?;
        let body = build_anthropic_messages_request_with_defaults(
            request,
            stream,
            self.default_max_tokens,
        );
        Ok(PreparedProviderRequest::new(url, self.auth_scheme, body)
            .with_extra_header("anthropic-version", self.api_version.clone()))
    }

    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
        parse_anthropic_messages_response(raw_json)
    }

    fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder> {
        Box::new(AnthropicStreamDecoder::new())
    }
}

fn resolve_anthropic_messages_base_url(
    base_url: &HttpBaseUrl,
) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    let path = base_url.path();
    if path.ends_with("/messages") {
        Ok(base_url.clone())
    } else if path.ends_with("/v1") {
        base_url.join_path("/messages")
    } else {
        base_url.join_path("/v1/messages")
    }
}

/// Resolves a clean base URL into an Anthropic `/v1/messages` [`HttpBaseUrl`].
pub fn resolve_anthropic_messages_url(base_url: &str) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    let clean = HttpBaseUrl::parse(base_url.trim())?;
    resolve_anthropic_messages_base_url(&clean)
}

fn flush_pending_tool_results(pending: &mut Vec<Value>, messages: &mut Vec<Value>) {
    if !pending.is_empty() {
        let blocks = std::mem::take(pending);
        messages.push(json!({
            "role": "user",
            "content": blocks,
        }));
    }
}

/// Builds an Anthropic Claude Messages API JSON request body.
///
/// Groups consecutive [`ChatRole::Tool`] messages into a single `"user"` turn containing
/// `tool_result` content blocks.
#[must_use]
pub fn build_anthropic_messages_request(req: &ChatCompletionRequest) -> Value {
    build_anthropic_messages_request_with_defaults(
        req,
        req.is_stream(),
        DEFAULT_ANTHROPIC_MAX_TOKENS,
    )
}

fn build_anthropic_messages_request_with_defaults(
    req: &ChatCompletionRequest,
    stream: bool,
    default_max_tokens: u32,
) -> Value {
    let mut system_parts = Vec::new();
    let mut messages = Vec::new();
    let mut pending_tool_results = Vec::new();

    for msg in req.messages() {
        if msg.role() != ChatRole::Tool {
            flush_pending_tool_results(&mut pending_tool_results, &mut messages);
        }

        match msg.role() {
            ChatRole::System => {
                if !msg.content().is_empty() {
                    system_parts.push(msg.content());
                }
            }
            ChatRole::User => {
                if !msg.parts().is_empty() {
                    let mut blocks = Vec::with_capacity(msg.parts().len() + 1);
                    if !msg.content().is_empty() {
                        blocks.push(json!({ "type": "text", "text": msg.content() }));
                    }
                    for part in msg.parts() {
                        blocks.push(match part {
                            ContentPart::Text { text } => json!({ "type": "text", "text": text }),
                            ContentPart::ImageUrl { url, .. } => json!({
                                "type": "image",
                                "source": { "type": "url", "url": url },
                            }),
                            ContentPart::InlineData {
                                mime_type,
                                data_base64,
                            } => json!({
                                "type": "image",
                                "source": {
                                    "type": "base64",
                                    "media_type": mime_type,
                                    "data": data_base64,
                                }
                            }),
                        });
                    }
                    messages.push(json!({ "role": "user", "content": blocks }));
                } else {
                    messages.push(json!({ "role": "user", "content": msg.content() }));
                }
            }
            ChatRole::Assistant => {
                if !msg.tool_calls().is_empty() {
                    let mut blocks = Vec::with_capacity(msg.tool_calls().len() + 1);
                    if !msg.content().is_empty() {
                        blocks.push(json!({ "type": "text", "text": msg.content() }));
                    }
                    for (idx, call) in msg.tool_calls().iter().enumerate() {
                        let input = match call.arguments() {
                            Value::Object(_) => call.arguments().clone(),
                            Value::String(s) => serde_json::from_str::<Value>(s)
                                .unwrap_or_else(|_| Value::Object(Map::new())),
                            other => json!({ "value": other }),
                        };
                        blocks.push(json!({
                            "type": "tool_use",
                            "id": call.id().map(ToOwned::to_owned).unwrap_or_else(|| format!("toolu_{idx}")),
                            "name": call.name(),
                            "input": input,
                        }));
                    }
                    messages.push(json!({ "role": "assistant", "content": blocks }));
                } else {
                    messages.push(json!({ "role": "assistant", "content": msg.content() }));
                }
            }
            ChatRole::Tool => {
                pending_tool_results.push(json!({
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id().unwrap_or(""),
                    "content": msg.content(),
                }));
            }
        }
    }
    flush_pending_tool_results(&mut pending_tool_results, &mut messages);

    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(req.model().to_owned()));
    body.insert(
        "max_tokens".to_owned(),
        json!(req.max_tokens().unwrap_or(default_max_tokens)),
    );
    if !system_parts.is_empty() {
        body.insert(
            "system".to_owned(),
            Value::String(system_parts.join("\n\n")),
        );
    }
    body.insert("messages".to_owned(), Value::Array(messages));
    if let Some(temp) = req.temperature() {
        body.insert("temperature".to_owned(), json!(temp));
    }
    if !req.tools().is_empty() {
        let tools: Vec<Value> = req
            .tools()
            .iter()
            .map(|tool| {
                let mut obj = Map::new();
                obj.insert("name".to_owned(), Value::String(tool.name().to_owned()));
                if let Some(desc) = tool.description() {
                    obj.insert("description".to_owned(), Value::String(desc.to_owned()));
                }
                obj.insert("input_schema".to_owned(), tool.parameters().clone());
                Value::Object(obj)
            })
            .collect();
        body.insert("tools".to_owned(), Value::Array(tools));
    }
    if let Some(choice) = req.tool_choice() {
        let wire_choice = match choice {
            ToolChoice::Auto => json!({ "type": "auto" }),
            ToolChoice::None => json!({ "type": "none" }),
            ToolChoice::Required => json!({ "type": "any" }),
            ToolChoice::Named(name) => json!({ "type": "tool", "name": name }),
        };
        body.insert("tool_choice".to_owned(), wire_choice);
    }
    if let Some(thinking) = req.thinking()
        && let Some(budget) = thinking.budget_tokens()
    {
        body.insert(
            "thinking".to_owned(),
            json!({ "type": "enabled", "budget_tokens": budget }),
        );
    }
    if stream {
        body.insert("stream".to_owned(), Value::Bool(true));
    }

    Value::Object(body)
}

fn parse_anthropic_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usage")?.as_object()?;
    let inp = usage.get("input_tokens").and_then(Value::as_u64);
    let out = usage.get("output_tokens").and_then(Value::as_u64);
    let cached = usage.get("cache_read_input_tokens").and_then(Value::as_u64);

    let mut result = TokenUsage::new();
    if let Some(v) = inp {
        result = result.with_prompt_tokens(v);
    }
    if let Some(v) = out {
        result = result.with_completion_tokens(v);
    }
    if let (Some(i), Some(o)) = (inp, out) {
        result = result.with_total_tokens(i.saturating_add(o));
    }
    if let Some(v) = cached {
        result = result.with_cached_tokens(v);
    }
    Some(result)
}

/// Parses a non-streaming Anthropic Claude Messages JSON response body.
pub fn parse_anthropic_messages_response(
    raw_json: &str,
) -> Result<ChatCompletionResponse, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;

    let mut combined_text = String::new();
    let mut tool_calls = Vec::new();

    if let Some(blocks) = parsed.get("content").and_then(Value::as_array) {
        for block in blocks {
            match block.get("type").and_then(Value::as_str) {
                Some("text") => {
                    if let Some(t) = block.get("text").and_then(Value::as_str) {
                        combined_text.push_str(t);
                    }
                }
                Some("tool_use") => {
                    let name = block
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or(ProtocolError::MissingField("content[].name"))?
                        .to_owned();
                    let arguments = block
                        .get("input")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(Map::new()));
                    let mut tc = ToolCall::new(name, arguments);
                    if let Some(id) = block.get("id").and_then(Value::as_str) {
                        tc = tc.with_id(id);
                    }
                    tool_calls.push(tc);
                }
                _ => {}
            }
        }
    }

    let text = (!combined_text.is_empty()).then_some(combined_text);
    let finish_reason = parsed
        .get("stop_reason")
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
        .with_usage(parse_anthropic_usage(&parsed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, ToolCallAccumulator, ToolDefinition};

    #[test]
    fn anthropic_request_groups_tool_results_and_decodes_stateful_sse_blocks()
    -> Result<(), ProtocolError> {
        let url = resolve_anthropic_messages_url("https://api.anthropic.com")
            .map_err(ProtocolError::from)?;
        assert_eq!(url.as_str(), "https://api.anthropic.com/v1/messages");

        let req = ChatCompletionRequest::new(
            "claude-sonnet-4-20250514",
            vec![
                ChatMessage::system("You are helpful."),
                ChatMessage::user("Check two items."),
                ChatMessage::assistant_tool_calls(
                    "Checking now.",
                    vec![
                        ToolCall::new("lookup", json!({"id": 1})).with_id("toolu_1"),
                        ToolCall::new("lookup", json!({"id": 2})).with_id("toolu_2"),
                    ],
                ),
                ChatMessage::tool_result("toolu_1", "lookup", "ok-1"),
                ChatMessage::tool_result("toolu_2", "lookup", "ok-2"),
            ],
        )
        .with_max_tokens(1024)
        .with_tools(vec![ToolDefinition::new(
            "lookup",
            json!({"type": "object", "properties": {"id": {"type": "integer"}}}),
        )])
        .with_stream(true);

        let body = build_anthropic_messages_request(&req);
        assert_eq!(body.get("system"), Some(&json!("You are helpful.")));
        assert_eq!(body.get("max_tokens"), Some(&json!(1024)));
        assert_eq!(body.get("stream"), Some(&json!(true)));
        let msgs = body
            .get("messages")
            .and_then(Value::as_array)
            .ok_or(ProtocolError::MissingField("messages"))?;
        // Grouped: [user, assistant, user(2 tool_result blocks)]
        assert_eq!(msgs.len(), 3);
        let grouped = msgs
            .get(2)
            .and_then(|m| m.get("content"))
            .and_then(Value::as_array)
            .ok_or(ProtocolError::MissingField("messages[2].content"))?;
        assert_eq!(grouped.len(), 2);
        assert_eq!(
            grouped.first().and_then(|b| b.get("type")),
            Some(&json!("tool_result"))
        );

        let sse_frames = [
            SseDataFrame::event(
                "message_start",
                json!({
                    "type": "message_start",
                    "message": {
                        "usage": {
                            "input_tokens": 50,
                            "cache_read_input_tokens": 20
                        }
                    }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_start",
                json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": { "type": "text", "text": "" }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_delta",
                json!({
                    "type": "content_block_delta",
                    "index": 0,
                    "delta": { "type": "text_delta", "text": "Hello " }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_stop",
                json!({ "type": "content_block_stop", "index": 0 }).to_string(),
            ),
            SseDataFrame::event(
                "content_block_start",
                json!({
                    "type": "content_block_start",
                    "index": 1,
                    "content_block": {
                        "type": "tool_use",
                        "id": "toolu_99",
                        "name": "lookup"
                    }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_delta",
                json!({
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": { "type": "input_json_delta", "partial_json": "{\"id\":" }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_delta",
                json!({
                    "type": "content_block_delta",
                    "index": 1,
                    "delta": { "type": "input_json_delta", "partial_json": "99}" }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "content_block_stop",
                json!({ "type": "content_block_stop", "index": 1 }).to_string(),
            ),
            SseDataFrame::event(
                "message_delta",
                json!({
                    "type": "message_delta",
                    "delta": { "stop_reason": "tool_use" },
                    "usage": { "output_tokens": 25 }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "message_stop",
                json!({ "type": "message_stop" }).to_string(),
            ),
        ];

        let mut decoder = AnthropicStreamDecoder::new();
        let mut events = Vec::new();
        for frame in &sse_frames {
            decoder.decode_frame(frame, &mut events)?;
        }

        let mut text = String::new();
        let mut acc = ToolCallAccumulator::new();
        let mut stop_reason = None;
        let mut usage = None;
        let mut saw_done = false;
        for ev in events {
            match ev {
                StreamEvent::Delta(d) => {
                    text.push_str(d.text());
                    for tc in d.tool_calls() {
                        acc.push(tc.clone())?;
                    }
                    if let Some(r) = d.finish_reason() {
                        stop_reason = Some(r.clone());
                    }
                    if let Some(u) = d.usage() {
                        usage = Some(u.clone());
                    }
                }
                StreamEvent::Done => saw_done = true,
            }
        }

        assert_eq!(text, "Hello ");
        assert_eq!(stop_reason, Some(FinishReason::ToolCalls));
        assert!(saw_done);
        let usage = usage.ok_or(ProtocolError::MissingField("usage"))?;
        assert_eq!(usage.prompt_tokens(), Some(50));
        assert_eq!(usage.completion_tokens(), Some(25));
        assert_eq!(usage.total_tokens(), Some(75));
        assert_eq!(usage.cached_tokens(), Some(20));

        let calls = acc.finish()?;
        let tc = calls
            .first()
            .ok_or(ProtocolError::MissingField("calls[0]"))?;
        assert_eq!(tc.id(), Some("toolu_99"));
        assert_eq!(tc.name(), "lookup");
        assert_eq!(tc.arguments(), &json!({ "id": 99 }));
        Ok(())
    }
}

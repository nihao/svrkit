//! Pure OpenAI Responses API (`/responses`) wire protocol codec, stateful SSE stream decoder,
//! request/response builders, and URL resolution.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use svrkit_http::{HttpBaseUrl, HttpBaseUrlError};

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, ContentPart, FinishReason,
    LlmProvider, ProtocolError, StreamDelta, StreamEvent, TokenUsage, ToolCall, ToolCallDelta,
    ToolChoice,
};
use crate::codec::openai::parse_json_arguments_value;
use crate::codec::{LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
use crate::sse::SseDataFrame;

/// Built-in [`LlmWireCodec`] for the OpenAI Responses API (`/responses`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenAiResponsesCodec {
    auth_scheme: Option<ProviderAuthScheme>,
}

impl OpenAiResponsesCodec {
    /// Creates an OpenAI Responses API codec using `Authorization: Bearer`.
    #[must_use]
    pub const fn new() -> Self {
        Self { auth_scheme: None }
    }

    /// Overrides the HTTP authentication header scheme.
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

/// Stateful per-stream SSE decoder for the OpenAI Responses API.
///
/// Tracks `item_id` -> monotonic tool-call slot indices across
/// `response.output_item.added`, `response.output_text.delta`,
/// `response.function_call_arguments.delta`, and `response.completed` / `response.incomplete`
/// events.
#[derive(Debug, Default, Clone)]
pub struct OpenAiResponsesStreamDecoder {
    item_slots: BTreeMap<String, usize>,
    output_index_slots: BTreeMap<usize, usize>,
    next_tool_idx: usize,
    saw_tool_calls: bool,
    emitted_done: bool,
}

impl OpenAiResponsesStreamDecoder {
    /// Creates a new [`OpenAiResponsesStreamDecoder`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            item_slots: BTreeMap::new(),
            output_index_slots: BTreeMap::new(),
            next_tool_idx: 0,
            saw_tool_calls: false,
            emitted_done: false,
        }
    }

    fn slot_for(&mut self, item_id: Option<&str>, output_index: Option<usize>) -> usize {
        if let Some(id) = item_id
            && let Some(&slot) = self.item_slots.get(id)
        {
            return slot;
        }
        if let Some(out_idx) = output_index
            && let Some(&slot) = self.output_index_slots.get(&out_idx)
        {
            if let Some(id) = item_id {
                self.item_slots.insert(id.to_owned(), slot);
            }
            return slot;
        }
        let slot = self.next_tool_idx;
        self.next_tool_idx = self.next_tool_idx.saturating_add(1);
        if let Some(id) = item_id {
            self.item_slots.insert(id.to_owned(), slot);
        }
        if let Some(out_idx) = output_index {
            self.output_index_slots.insert(out_idx, slot);
        }
        slot
    }
}

impl LlmStreamDecoder for OpenAiResponsesStreamDecoder {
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
            "response.output_text.delta" => {
                if let Some(text) = parsed.get("delta").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    out.push(StreamEvent::Delta(StreamDelta::new().with_text(text)));
                }
            }
            "response.output_item.added" => {
                if let Some(item) = parsed.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let item_id = item.get("id").and_then(Value::as_str);
                    let output_index = parsed
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok());
                    let slot = self.slot_for(item_id, output_index);
                    self.saw_tool_calls = true;

                    let mut tc = ToolCallDelta::new(slot);
                    if let Some(call_id) = item.get("call_id").and_then(Value::as_str).or(item_id) {
                        tc = tc.with_id(call_id);
                    }
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        tc = tc.with_name(name);
                    }
                    let mut delta = StreamDelta::new();
                    delta.push_tool_call(tc);
                    out.push(StreamEvent::Delta(delta));
                }
            }
            "response.function_call_arguments.delta" => {
                if let Some(arg_delta) = parsed.get("delta").and_then(Value::as_str)
                    && !arg_delta.is_empty()
                {
                    let item_id = parsed.get("item_id").and_then(Value::as_str);
                    let output_index = parsed
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .and_then(|n| usize::try_from(n).ok());
                    let slot = self.slot_for(item_id, output_index);
                    self.saw_tool_calls = true;

                    let mut delta = StreamDelta::new();
                    delta.push_tool_call(ToolCallDelta::new(slot).with_arguments_delta(arg_delta));
                    out.push(StreamEvent::Delta(delta));
                }
            }
            "response.completed" | "response.incomplete" => {
                let response_obj = parsed.get("response").unwrap_or(&parsed);
                let usage = parse_responses_usage(response_obj);
                let finish_reason =
                    parse_responses_finish_reason(response_obj, self.saw_tool_calls);
                let delta = StreamDelta::new()
                    .with_finish_reason(finish_reason)
                    .with_usage(usage);
                if !delta.is_empty() {
                    out.push(StreamEvent::Delta(delta));
                }
                self.emitted_done = true;
                out.push(StreamEvent::Done);
            }
            "response.failed" | "error" => {
                return Err(ProtocolError::UpstreamStreamError);
            }
            _ => {}
        }

        Ok(())
    }
}

impl LlmWireCodec for OpenAiResponsesCodec {
    fn provider_name(&self) -> &'static str {
        "openai_responses"
    }

    fn provider_kind(&self) -> LlmProvider {
        LlmProvider::OpenAiResponses
    }

    fn resolve_client_endpoint(
        &self,
        base_url: &HttpBaseUrl,
    ) -> Result<HttpBaseUrl, ProtocolError> {
        Ok(resolve_openai_responses_base_url(base_url)?)
    }

    fn prepare_request(
        &self,
        base_url: &HttpBaseUrl,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> Result<PreparedProviderRequest, ProtocolError> {
        let url = resolve_openai_responses_base_url(base_url)?;
        Ok(PreparedProviderRequest::new(
            url,
            self.effective_auth(),
            build_openai_responses_request_with_stream(request, stream),
        ))
    }

    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
        parse_openai_responses_response(raw_json)
    }

    fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder> {
        Box::new(OpenAiResponsesStreamDecoder::new())
    }
}

fn resolve_openai_responses_base_url(
    base_url: &HttpBaseUrl,
) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    if base_url.path().ends_with("/responses") {
        Ok(base_url.clone())
    } else {
        base_url.join_path("/responses")
    }
}

/// Resolves a clean base URL into an OpenAI `/responses` [`HttpBaseUrl`].
pub fn resolve_openai_responses_url(base_url: &str) -> Result<HttpBaseUrl, HttpBaseUrlError> {
    let clean = HttpBaseUrl::parse(base_url.trim())?;
    resolve_openai_responses_base_url(&clean)
}

/// Builds an OpenAI Responses API JSON request body.
#[must_use]
pub fn build_openai_responses_request(req: &ChatCompletionRequest) -> Value {
    build_openai_responses_request_with_stream(req, req.is_stream())
}

fn build_openai_responses_request_with_stream(req: &ChatCompletionRequest, stream: bool) -> Value {
    let mut system_sections = Vec::new();
    let mut input_items = Vec::new();

    for msg in req.messages() {
        match msg.role() {
            ChatRole::System => {
                if !msg.content().is_empty() {
                    system_sections.push(msg.content());
                }
            }
            ChatRole::User => {
                if !msg.parts().is_empty() {
                    let mut parts = Vec::with_capacity(msg.parts().len() + 1);
                    if !msg.content().is_empty() {
                        parts.push(json!({ "type": "input_text", "text": msg.content() }));
                    }
                    for part in msg.parts() {
                        parts.push(match part {
                            ContentPart::Text { text } => {
                                json!({ "type": "input_text", "text": text })
                            }
                            ContentPart::ImageUrl { url, detail } => {
                                let mut obj = Map::new();
                                obj.insert(
                                    "type".to_owned(),
                                    Value::String("input_image".to_owned()),
                                );
                                obj.insert("image_url".to_owned(), Value::String(url.clone()));
                                if let Some(d) = detail {
                                    obj.insert("detail".to_owned(), Value::String(d.clone()));
                                }
                                Value::Object(obj)
                            }
                            ContentPart::InlineData {
                                mime_type,
                                data_base64,
                            } => json!({
                                "type": "input_image",
                                "image_url": format!("data:{mime_type};base64,{data_base64}"),
                            }),
                        });
                    }
                    input_items.push(json!({
                        "type": "message",
                        "role": "user",
                        "content": parts,
                    }));
                } else {
                    input_items.push(json!({
                        "type": "message",
                        "role": "user",
                        "content": msg.content(),
                    }));
                }
            }
            ChatRole::Assistant => {
                if !msg.content().is_empty() {
                    input_items.push(json!({
                        "type": "message",
                        "role": "assistant",
                        "content": msg.content(),
                    }));
                }
                for (idx, call) in msg.tool_calls().iter().enumerate() {
                    let args_str = match call.arguments() {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    input_items.push(json!({
                        "type": "function_call",
                        "call_id": call.id().map(ToOwned::to_owned).unwrap_or_else(|| format!("call_{idx}")),
                        "name": call.name(),
                        "arguments": args_str,
                    }));
                }
            }
            ChatRole::Tool => {
                input_items.push(json!({
                    "type": "function_call_output",
                    "call_id": msg.tool_call_id().unwrap_or(""),
                    "output": msg.content(),
                }));
            }
        }
    }

    let mut body = Map::new();
    body.insert("model".to_owned(), Value::String(req.model().to_owned()));
    if !system_sections.is_empty() {
        body.insert(
            "instructions".to_owned(),
            Value::String(system_sections.join("\n\n")),
        );
    }
    body.insert("input".to_owned(), Value::Array(input_items));
    if let Some(temp) = req.temperature() {
        body.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens() {
        body.insert("max_output_tokens".to_owned(), json!(max_tokens));
    }
    if let Some(effort) = req.reasoning_effort() {
        body.insert("reasoning".to_owned(), json!({ "effort": effort.as_str() }));
    }
    if !req.tools().is_empty() {
        let tools: Vec<Value> = req
            .tools()
            .iter()
            .map(|tool| {
                let mut obj = Map::new();
                obj.insert("type".to_owned(), Value::String("function".to_owned()));
                obj.insert("name".to_owned(), Value::String(tool.name().to_owned()));
                if let Some(desc) = tool.description() {
                    obj.insert("description".to_owned(), Value::String(desc.to_owned()));
                }
                obj.insert("parameters".to_owned(), tool.parameters().clone());
                Value::Object(obj)
            })
            .collect();
        body.insert("tools".to_owned(), Value::Array(tools));
    }
    if let Some(choice) = req.tool_choice() {
        let wire_choice = match choice {
            ToolChoice::Auto => Value::String("auto".to_owned()),
            ToolChoice::None => Value::String("none".to_owned()),
            ToolChoice::Required => Value::String("required".to_owned()),
            ToolChoice::Named(name) => json!({ "type": "function", "name": name }),
        };
        body.insert("tool_choice".to_owned(), wire_choice);
    }
    if let Some(schema) = req.response_schema() {
        let mut format = Map::new();
        format.insert("type".to_owned(), Value::String("json_schema".to_owned()));
        format.insert("name".to_owned(), Value::String(schema.name().to_owned()));
        if let Some(desc) = schema.description() {
            format.insert("description".to_owned(), Value::String(desc.to_owned()));
        }
        format.insert("schema".to_owned(), schema.schema().clone());
        format.insert("strict".to_owned(), Value::Bool(schema.is_strict()));
        body.insert(
            "text".to_owned(),
            json!({ "format": Value::Object(format) }),
        );
    }
    if stream {
        body.insert("stream".to_owned(), Value::Bool(true));
    }

    Value::Object(body)
}

fn parse_responses_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usage")?.as_object()?;
    let mut out = TokenUsage::new();
    if let Some(v) = usage.get("input_tokens").and_then(Value::as_u64) {
        out = out.with_prompt_tokens(v);
    }
    if let Some(v) = usage.get("output_tokens").and_then(Value::as_u64) {
        out = out.with_completion_tokens(v);
    }
    if let Some(v) = usage.get("total_tokens").and_then(Value::as_u64) {
        out = out.with_total_tokens(v);
    }
    if let Some(v) = usage
        .get("input_tokens_details")
        .and_then(|d| d.get("cached_tokens"))
        .and_then(Value::as_u64)
    {
        out = out.with_cached_tokens(v);
    }
    if let Some(v) = usage
        .get("output_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
    {
        out = out.with_reasoning_tokens(v);
    }
    Some(out)
}

fn parse_responses_finish_reason(root: &Value, has_tool_calls: bool) -> Option<FinishReason> {
    if let Some(reason) = root
        .get("incomplete_details")
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return Some(FinishReason::from_wire(reason));
    }
    let status = root
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())?;
    if status == "completed" && has_tool_calls {
        return Some(FinishReason::ToolCalls);
    }
    Some(FinishReason::from_wire(status))
}

/// Parses a non-streaming OpenAI Responses API JSON response body.
pub fn parse_openai_responses_response(
    raw_json: &str,
) -> Result<ChatCompletionResponse, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;

    let mut combined_text = String::new();
    let mut tool_calls = Vec::new();
    let mut saw_refusal = false;

    if let Some(output) = parsed.get("output").and_then(Value::as_array) {
        for item in output {
            match item.get("type").and_then(Value::as_str) {
                Some("message") => {
                    if let Some(parts) = item.get("content").and_then(Value::as_array) {
                        for part in parts {
                            match part.get("type").and_then(Value::as_str) {
                                Some("output_text" | "text") => {
                                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                                        combined_text.push_str(t);
                                    }
                                }
                                Some("refusal") => {
                                    saw_refusal = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }
                Some("function_call") => {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or(ProtocolError::MissingField("output[].name"))?
                        .to_owned();
                    let arguments = match item.get("arguments") {
                        Some(raw_args) => parse_json_arguments_value(raw_args)?,
                        None => Value::Object(Map::new()),
                    };
                    let mut tc = ToolCall::new(name, arguments);
                    if let Some(id) = item
                        .get("call_id")
                        .and_then(Value::as_str)
                        .or_else(|| item.get("id").and_then(Value::as_str))
                    {
                        tc = tc.with_id(id);
                    }
                    tool_calls.push(tc);
                }
                _ => {}
            }
        }
    }

    if combined_text.is_empty()
        && let Some(shortcut) = parsed.get("output_text").and_then(Value::as_str)
        && !shortcut.is_empty()
    {
        combined_text.push_str(shortcut);
    }

    let text = (!combined_text.is_empty()).then_some(combined_text);
    let finish_reason = if saw_refusal && text.is_none() {
        Some(FinishReason::ContentFilter)
    } else {
        parse_responses_finish_reason(&parsed, !tool_calls.is_empty())
    };

    if text.is_none() && tool_calls.is_empty() && finish_reason.is_none() {
        return Err(ProtocolError::EmptyResponse);
    }

    Ok(ChatCompletionResponse::new()
        .with_text(text)
        .with_tool_calls(tool_calls)
        .with_finish_reason(finish_reason)
        .with_usage(parse_responses_usage(&parsed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, ToolCallAccumulator};

    #[test]
    fn openai_responses_request_and_stateful_sse_decoding() -> Result<(), ProtocolError> {
        let url = resolve_openai_responses_url("https://api.openai.com/v1/")
            .map_err(ProtocolError::from)?;
        assert_eq!(url.as_str(), "https://api.openai.com/v1/responses");

        let req = ChatCompletionRequest::new(
            "gpt-5",
            vec![
                ChatMessage::system("Be precise."),
                ChatMessage::user("Sum 2 + 3"),
            ],
        )
        .with_max_tokens(512)
        .with_stream(true);
        let body = build_openai_responses_request(&req);
        assert_eq!(body.get("instructions"), Some(&json!("Be precise.")));
        assert_eq!(body.get("max_output_tokens"), Some(&json!(512)));
        assert_eq!(body.get("stream"), Some(&json!(true)));

        let frames = [
            SseDataFrame::event(
                "response.output_text.delta",
                json!({ "type": "response.output_text.delta", "delta": "Checking " }).to_string(),
            ),
            SseDataFrame::event(
                "response.output_item.added",
                json!({
                    "type": "response.output_item.added",
                    "output_index": 1,
                    "item": {
                        "id": "fc_item_1",
                        "type": "function_call",
                        "call_id": "call_resp_1",
                        "name": "add"
                    }
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "response.function_call_arguments.delta",
                json!({
                    "type": "response.function_call_arguments.delta",
                    "item_id": "fc_item_1",
                    "output_index": 1,
                    "delta": "{\"a\":2,"
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "response.function_call_arguments.delta",
                json!({
                    "type": "response.function_call_arguments.delta",
                    "item_id": "fc_item_1",
                    "output_index": 1,
                    "delta": "\"b\":3}"
                })
                .to_string(),
            ),
            SseDataFrame::event(
                "response.completed",
                json!({
                    "type": "response.completed",
                    "response": {
                        "status": "completed",
                        "usage": {
                            "input_tokens": 20,
                            "output_tokens": 12,
                            "total_tokens": 32,
                            "input_tokens_details": { "cached_tokens": 8 },
                            "output_tokens_details": { "reasoning_tokens": 4 }
                        }
                    }
                })
                .to_string(),
            ),
        ];

        let mut decoder = OpenAiResponsesStreamDecoder::new();
        let mut events = Vec::new();
        for frame in &frames {
            decoder.decode_frame(frame, &mut events)?;
        }

        let mut text = String::new();
        let mut acc = ToolCallAccumulator::new();
        let mut final_reason = None;
        let mut final_usage = None;
        let mut saw_done = false;

        for ev in events {
            match ev {
                StreamEvent::Delta(d) => {
                    text.push_str(d.text());
                    for tc in d.tool_calls() {
                        acc.push(tc.clone())?;
                    }
                    if let Some(r) = d.finish_reason() {
                        final_reason = Some(r.clone());
                    }
                    if let Some(u) = d.usage() {
                        final_usage = Some(u.clone());
                    }
                }
                StreamEvent::Done => saw_done = true,
            }
        }

        assert_eq!(text, "Checking ");
        assert_eq!(final_reason, Some(FinishReason::ToolCalls));
        let usage = final_usage.ok_or(ProtocolError::MissingField("usage"))?;
        assert_eq!(usage.prompt_tokens(), Some(20));
        assert_eq!(usage.completion_tokens(), Some(12));
        assert_eq!(usage.total_tokens(), Some(32));
        assert_eq!(usage.cached_tokens(), Some(8));
        assert_eq!(usage.reasoning_tokens(), Some(4));
        assert!(saw_done);

        let calls = acc.finish()?;
        let call = calls
            .first()
            .ok_or(ProtocolError::MissingField("calls[0]"))?;
        assert_eq!(call.id(), Some("call_resp_1"));
        assert_eq!(call.name(), "add");
        assert_eq!(call.arguments(), &json!({ "a": 2, "b": 3 }));
        Ok(())
    }
}

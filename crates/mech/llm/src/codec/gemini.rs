//! Pure Google Gemini (AI Studio & Vertex AI) `generateContent` / `streamGenerateContent` wire
//! protocol codec, stateful stream decoder, builders, parsers, and URL resolution.

use serde_json::{Map, Value, json};
use svrkit_http::HttpBaseUrl;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, ContentPart, FinishReason,
    GeminiSchemaField, JsonSchemaSpec, LlmProvider, ProtocolError, StreamDelta, StreamEvent,
    TokenUsage, ToolCall, ToolCallDelta, ToolChoice,
};
use crate::codec::{LlmStreamDecoder, LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
use crate::sse::SseDataFrame;

/// Built-in [`LlmWireCodec`] for Google Gemini `generateContent` / `streamGenerateContent`
/// (supporting both Google AI Studio `x-goog-api-key` and Vertex AI `Authorization: Bearer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeminiCodec {
    auth_scheme: ProviderAuthScheme,
    provider_kind: LlmProvider,
}

impl Default for GeminiCodec {
    fn default() -> Self {
        Self::ai_studio()
    }
}

impl GeminiCodec {
    /// Creates a Gemini codec configured for Google AI Studio (`x-goog-api-key`).
    #[must_use]
    pub const fn ai_studio() -> Self {
        Self {
            auth_scheme: ProviderAuthScheme::SecretHeader("x-goog-api-key"),
            provider_kind: LlmProvider::Gemini,
        }
    }

    /// Creates a Gemini codec configured for Vertex AI (`Authorization: Bearer`).
    #[must_use]
    pub const fn vertex_ai() -> Self {
        Self {
            auth_scheme: ProviderAuthScheme::Bearer,
            provider_kind: LlmProvider::VertexGemini,
        }
    }

    /// Overrides the HTTP authentication header scheme.
    #[must_use]
    pub const fn with_auth_scheme(mut self, scheme: ProviderAuthScheme) -> Self {
        self.auth_scheme = scheme;
        self
    }
}

/// Stateful per-stream SSE decoder for Google Gemini `streamGenerateContent`, maintaining a
/// monotonic `next_tool_idx` counter across frames so parallel/multi-frame `functionCall` parts
/// never collide at index `0`.
#[derive(Debug, Default, Clone)]
pub struct GeminiStreamDecoder {
    next_tool_idx: usize,
}

impl GeminiStreamDecoder {
    /// Creates a new [`GeminiStreamDecoder`].
    #[must_use]
    pub const fn new() -> Self {
        Self { next_tool_idx: 0 }
    }

    /// Returns the next tool-call index that will be assigned.
    #[must_use]
    pub const fn next_tool_idx(&self) -> usize {
        self.next_tool_idx
    }
}

impl LlmStreamDecoder for GeminiStreamDecoder {
    fn decode_frame(
        &mut self,
        frame: &SseDataFrame,
        out: &mut Vec<StreamEvent>,
    ) -> Result<(), ProtocolError> {
        if let Some(event) = parse_gemini_sse_data_with_tool_index(frame, &mut self.next_tool_idx)?
        {
            out.push(event);
        }
        Ok(())
    }
}

impl LlmWireCodec for GeminiCodec {
    fn provider_name(&self) -> &'static str {
        match self.provider_kind {
            LlmProvider::VertexGemini => "vertex_gemini",
            _ => "gemini",
        }
    }

    fn provider_kind(&self) -> LlmProvider {
        self.provider_kind
    }

    fn prepare_request(
        &self,
        base_url: &HttpBaseUrl,
        request: &ChatCompletionRequest,
        stream: bool,
    ) -> Result<PreparedProviderRequest, ProtocolError> {
        let url = if stream {
            resolve_gemini_stream_generate_content_url(base_url.as_str(), request.model())?
        } else {
            resolve_gemini_generate_content_url(base_url.as_str(), request.model())?
        };
        let mut prepared = PreparedProviderRequest::new(
            url,
            self.auth_scheme,
            build_gemini_generate_content_request(request),
        );
        if stream {
            prepared = prepared.with_query_param("alt", "sse");
        }
        Ok(prepared)
    }

    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
        parse_gemini_generate_content_response(raw_json)
    }

    fn new_stream_decoder(&self) -> Box<dyn LlmStreamDecoder> {
        Box::new(GeminiStreamDecoder::new())
    }
}

/// Validates a Gemini model identifier (accepting `"gemini-2.5-flash"`, `"models/gemini-2.5-flash"`,
/// or `"publishers/google/models/gemini-2.5-flash"` and returning the bare model id).
fn normalize_gemini_model(model: &str) -> Result<&str, ProtocolError> {
    let stripped = model
        .strip_prefix("publishers/google/models/")
        .or_else(|| model.strip_prefix("models/"))
        .unwrap_or(model);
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

/// Returns `true` when `path` targets a Vertex AI project/location root such as
/// `/v1/projects/{project}/locations/{location}` or `/v1beta1/projects/{project}/locations/{location}`.
fn is_vertex_location_path(path: &str) -> bool {
    let mut rev = path.split('/').filter(|s| !s.is_empty()).rev();
    let Some(location) = rev.next() else {
        return false;
    };
    if location.is_empty() || rev.next() != Some("locations") {
        return false;
    }
    let mut prefix_count = 0usize;
    let mut has_projects = false;
    for seg in rev {
        prefix_count += 1;
        if seg == "projects" {
            has_projects = true;
        }
    }
    prefix_count >= 2 && has_projects
}

fn resolve_gemini_action_url(
    base_url: &str,
    model: &str,
    action: &str,
) -> Result<HttpBaseUrl, ProtocolError> {
    let clean = HttpBaseUrl::parse(base_url.trim())?;
    let model_id = normalize_gemini_model(model)?;
    let path = clean.path();
    let suffix = if path.ends_with("/models") {
        format!("/{model_id}:{action}")
    } else if path.ends_with("/publishers/google") {
        format!("/models/{model_id}:{action}")
    } else if is_vertex_location_path(path) {
        format!("/publishers/google/models/{model_id}:{action}")
    } else if path.ends_with("/v1beta") || path.ends_with("/v1") || path.ends_with("/v1beta1") {
        format!("/models/{model_id}:{action}")
    } else {
        format!("/v1beta/models/{model_id}:{action}")
    };
    Ok(clean.join_path(&suffix)?)
}

/// Resolves a clean base URL (AI Studio or Vertex AI) and model name into a Gemini
/// `:generateContent` [`HttpBaseUrl`].
pub fn resolve_gemini_generate_content_url(
    base_url: &str,
    model: &str,
) -> Result<HttpBaseUrl, ProtocolError> {
    resolve_gemini_action_url(base_url, model, "generateContent")
}

/// Resolves a clean base URL (AI Studio or Vertex AI) and model name into a Gemini
/// `:streamGenerateContent` [`HttpBaseUrl`].
///
/// Callers targeting SSE streaming should attach the `alt=sse` query parameter via transport
/// request options rather than embedding query parameters in the base URL.
pub fn resolve_gemini_stream_generate_content_url(
    base_url: &str,
    model: &str,
) -> Result<HttpBaseUrl, ProtocolError> {
    resolve_gemini_action_url(base_url, model, "streamGenerateContent")
}

/// Builds a Gemini `generationConfig` JSON Schema fragment (`responseMimeType` + schema field).
#[must_use]
pub fn build_gemini_json_schema_config(spec: &JsonSchemaSpec) -> Value {
    let mut cfg = Map::new();
    cfg.insert(
        "responseMimeType".to_owned(),
        Value::String("application/json".to_owned()),
    );
    let key = match spec.gemini_schema_field() {
        GeminiSchemaField::ResponseSchema => "responseSchema",
        GeminiSchemaField::ResponseJsonSchema => "responseJsonSchema",
    };
    cfg.insert(key.to_owned(), spec.schema().clone());
    Value::Object(cfg)
}

fn flush_pending_tool_parts(pending: &mut Vec<Value>, contents: &mut Vec<Value>) {
    if !pending.is_empty() {
        let parts = std::mem::take(pending);
        contents.push(json!({
            "role": "user",
            "parts": parts,
        }));
    }
}

/// Builds a Gemini `generateContent` / `streamGenerateContent` JSON request body.
///
/// Consecutive parallel [`ChatRole::Tool`] messages are automatically grouped into a single
/// `"user"` turn containing multiple `functionResponse` parts to satisfy Gemini's strict
/// alternating-turn grammar.
#[must_use]
pub fn build_gemini_generate_content_request(req: &ChatCompletionRequest) -> Value {
    let mut system_parts = Vec::new();
    let mut contents = Vec::new();
    let mut pending_tool_parts = Vec::new();

    for msg in req.messages() {
        if msg.role() != ChatRole::Tool {
            flush_pending_tool_parts(&mut pending_tool_parts, &mut contents);
        }

        match msg.role() {
            ChatRole::System => {
                if !msg.content().is_empty() {
                    system_parts.push(json!({ "text": msg.content() }));
                }
            }
            ChatRole::User => {
                let mut parts = Vec::new();
                if !msg.content().is_empty() || msg.parts().is_empty() {
                    parts.push(json!({ "text": msg.content() }));
                }
                for part in msg.parts() {
                    parts.push(match part {
                        ContentPart::Text { text } => json!({ "text": text }),
                        ContentPart::ImageUrl { url, .. } => {
                            json!({ "fileData": { "fileUri": url } })
                        }
                        ContentPart::InlineData {
                            mime_type,
                            data_base64,
                        } => json!({
                            "inlineData": {
                                "mimeType": mime_type,
                                "data": data_base64,
                            }
                        }),
                    });
                }
                contents.push(json!({
                    "role": "user",
                    "parts": parts,
                }));
            }
            ChatRole::Assistant => {
                let mut parts = Vec::new();
                if !msg.content().is_empty() {
                    parts.push(json!({ "text": msg.content() }));
                }
                for call in msg.tool_calls() {
                    let mut fc = Map::new();
                    if let Some(id) = call.id() {
                        fc.insert("id".to_owned(), Value::String(id.to_owned()));
                    }
                    fc.insert("name".to_owned(), Value::String(call.name().to_owned()));
                    fc.insert("args".to_owned(), call.arguments().clone());

                    let mut part = Map::new();
                    part.insert("functionCall".to_owned(), Value::Object(fc));
                    if let Some(sig) = call.thought_signature() {
                        part.insert("thoughtSignature".to_owned(), Value::String(sig.to_owned()));
                    }
                    parts.push(Value::Object(part));
                }
                contents.push(json!({
                    "role": "model",
                    "parts": parts,
                }));
            }
            ChatRole::Tool => {
                let response_obj = match serde_json::from_str::<Value>(msg.content()) {
                    Ok(Value::Object(map)) => Value::Object(map),
                    Ok(other) => json!({ "result": other }),
                    Err(_) => json!({ "result": msg.content() }),
                };
                let mut fr = Map::new();
                if let Some(id) = msg.tool_call_id() {
                    fr.insert("id".to_owned(), Value::String(id.to_owned()));
                }
                fr.insert(
                    "name".to_owned(),
                    Value::String(msg.tool_name().unwrap_or_default().to_owned()),
                );
                fr.insert("response".to_owned(), response_obj);
                pending_tool_parts.push(json!({ "functionResponse": Value::Object(fr) }));
            }
        }
    }
    flush_pending_tool_parts(&mut pending_tool_parts, &mut contents);

    let mut body = Map::new();
    if !system_parts.is_empty() {
        body.insert(
            "systemInstruction".to_owned(),
            json!({ "parts": system_parts }),
        );
    }
    body.insert("contents".to_owned(), Value::Array(contents));

    if !req.tools().is_empty() {
        let decls: Vec<Value> = req
            .tools()
            .iter()
            .map(|tool| {
                let mut decl = Map::new();
                decl.insert("name".to_owned(), Value::String(tool.name().to_owned()));
                if let Some(desc) = tool.description() {
                    decl.insert("description".to_owned(), Value::String(desc.to_owned()));
                }
                decl.insert("parameters".to_owned(), tool.parameters().clone());
                Value::Object(decl)
            })
            .collect();
        body.insert(
            "tools".to_owned(),
            json!([{ "functionDeclarations": decls }]),
        );
    }

    if let Some(choice) = req.tool_choice() {
        let fc_cfg = match choice {
            ToolChoice::Auto => json!({ "mode": "AUTO" }),
            ToolChoice::None => json!({ "mode": "NONE" }),
            ToolChoice::Required => json!({ "mode": "ANY" }),
            ToolChoice::Named(name) => json!({
                "mode": "ANY",
                "allowedFunctionNames": [name],
            }),
        };
        body.insert(
            "toolConfig".to_owned(),
            json!({ "functionCallingConfig": fc_cfg }),
        );
    }

    let mut gen_cfg = Map::new();
    if let Some(temp) = req.temperature() {
        gen_cfg.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens() {
        gen_cfg.insert("maxOutputTokens".to_owned(), json!(max_tokens));
    }
    if let Some(thinking) = req.thinking()
        && !thinking.is_empty()
    {
        let mut thinking_cfg = Map::new();
        if let Some(level) = thinking.level() {
            thinking_cfg.insert(
                "thinkingLevel".to_owned(),
                Value::String(level.as_str().to_owned()),
            );
        }
        if let Some(budget) = thinking.budget_tokens() {
            thinking_cfg.insert("thinkingBudget".to_owned(), json!(budget));
        }
        if let Some(include_thoughts) = thinking.include_thoughts() {
            thinking_cfg.insert("includeThoughts".to_owned(), Value::Bool(include_thoughts));
        }
        gen_cfg.insert("thinkingConfig".to_owned(), Value::Object(thinking_cfg));
    }
    if let Some(schema) = req.response_schema()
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

fn parse_gemini_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usageMetadata")?.as_object()?;
    let mut out = TokenUsage::new();
    if let Some(v) = usage.get("promptTokenCount").and_then(Value::as_u64) {
        out = out.with_prompt_tokens(v);
    }
    if let Some(v) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
        out = out.with_completion_tokens(v);
    }
    if let Some(v) = usage.get("totalTokenCount").and_then(Value::as_u64) {
        out = out.with_total_tokens(v);
    }
    if let Some(v) = usage.get("cachedContentTokenCount").and_then(Value::as_u64) {
        out = out.with_cached_tokens(v);
    }
    if let Some(v) = usage.get("thoughtsTokenCount").and_then(Value::as_u64) {
        out = out.with_reasoning_tokens(v);
    }
    Some(out)
}

/// Parses a non-streaming Gemini `generateContent` JSON response body.
///
/// When `parts` contains no text or function calls (for example on `MAX_TOKENS`, `SAFETY`, or
/// `RECITATION`), returns a valid [`ChatCompletionResponse`] carrying the reported
/// [`FinishReason`] instead of failing with [`ProtocolError::EmptyResponse`].
pub fn parse_gemini_generate_content_response(
    raw_json: &str,
) -> Result<ChatCompletionResponse, ProtocolError> {
    let parsed: Value = serde_json::from_str(raw_json).map_err(|_| ProtocolError::InvalidJson)?;
    let usage = parse_gemini_usage(&parsed);

    let Some(candidate) = parsed
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    else {
        if let Some(block_reason) = parsed
            .get("promptFeedback")
            .and_then(|pf| pf.get("blockReason"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Ok(ChatCompletionResponse::new()
                .with_finish_reason(Some(FinishReason::from_wire(block_reason)))
                .with_usage(usage));
        }
        return Err(ProtocolError::EmptyResponse);
    };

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
                let arguments = fc
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new()));
                let mut tc = ToolCall::new(name, arguments);
                if let Some(id) = fc.get("id").and_then(Value::as_str) {
                    tc = tc.with_id(id);
                }
                if let Some(sig) = part.get("thoughtSignature").and_then(Value::as_str) {
                    tc = tc.with_thought_signature(sig);
                }
                tool_calls.push(tc);
            }
        }
    }

    let text = (!combined_text.is_empty()).then_some(combined_text);
    let finish_reason = candidate
        .get("finishReason")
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
        .with_usage(usage))
}

/// Parses a Gemini `streamGenerateContent` SSE `data:` frame into a [`StreamEvent`].
///
/// For multi-frame streams that may emit multiple `functionCall` parts across separate SSE frames,
/// prefer [`GeminiStreamDecoder`] or [`parse_gemini_sse_data_with_tool_index`] so tool-call
/// indices advance monotonically across frames.
pub fn parse_gemini_sse_data(frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError> {
    let mut next_tool_idx = 0usize;
    parse_gemini_sse_data_with_tool_index(frame, &mut next_tool_idx)
}

/// Parses a Gemini `streamGenerateContent` SSE `data:` frame into a [`StreamEvent`], advancing
/// `next_tool_idx` for every emitted `functionCall` across the lifetime of the stream.
pub fn parse_gemini_sse_data_with_tool_index(
    frame: &SseDataFrame,
    next_tool_idx: &mut usize,
) -> Result<Option<StreamEvent>, ProtocolError> {
    let payload = match frame {
        SseDataFrame::Done => return Ok(Some(StreamEvent::Done)),
        SseDataFrame::Event { data, .. } => data,
    };
    if payload.trim().is_empty() {
        return Ok(None);
    }

    let parsed: Value = serde_json::from_str(payload).map_err(|_| ProtocolError::InvalidJson)?;
    let usage = parse_gemini_usage(&parsed);

    let mut delta = StreamDelta::new().with_usage(usage);

    if let Some(candidate) = parsed
        .get("candidates")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
    {
        let finish_reason = candidate
            .get("finishReason")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(FinishReason::from_wire);
        delta = delta.with_finish_reason(finish_reason);

        if let Some(parts) = candidate
            .get("content")
            .and_then(|c| c.get("parts"))
            .and_then(Value::as_array)
        {
            for part in parts {
                let is_thought = part.get("thought").and_then(Value::as_bool) == Some(true);
                if !is_thought && let Some(text) = part.get("text").and_then(Value::as_str) {
                    delta.push_text(text);
                }
                if let Some(fc) = part.get("functionCall") {
                    let name = fc
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or(ProtocolError::MissingField("functionCall.name"))?
                        .to_owned();
                    let args = fc
                        .get("args")
                        .cloned()
                        .unwrap_or_else(|| Value::Object(Map::new()));
                    let index = *next_tool_idx;
                    *next_tool_idx = next_tool_idx.saturating_add(1);
                    let mut tc = ToolCallDelta::new(index)
                        .with_name(name)
                        .with_arguments_value(args);
                    if let Some(id) = fc.get("id").and_then(Value::as_str) {
                        tc = tc.with_id(id);
                    }
                    if let Some(sig) = part.get("thoughtSignature").and_then(Value::as_str) {
                        tc = tc.with_thought_signature(sig);
                    }
                    delta.push_tool_call(tc);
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
    use crate::chat::{ChatMessage, ThinkingConfig, ThinkingLevel, strip_json_fence};

    #[test]
    fn gemini_and_vertex_ai_url_resolution() -> Result<(), ProtocolError> {
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://generativelanguage.googleapis.com",
                "gemini-2.0-flash",
            )?
            .as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        );
        assert_eq!(
            resolve_gemini_stream_generate_content_url(
                "https://generativelanguage.googleapis.com/v1beta/",
                "models/gemini-2.0-flash",
            )?
            .as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:streamGenerateContent"
        );
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://us-central1-aiplatform.googleapis.com/v1/projects/my-proj/locations/us-central1",
                "gemini-2.5-pro",
            )?
            .as_str(),
            "https://us-central1-aiplatform.googleapis.com/v1/projects/my-proj/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
        );
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://generativelanguage.googleapis.com",
                "../evil"
            ),
            Err(ProtocolError::InvalidModel)
        );
        Ok(())
    }

    #[test]
    fn gemini_groups_consecutive_parallel_tool_results_into_single_user_turn()
    -> Result<(), ProtocolError> {
        let req = ChatCompletionRequest::new(
            "gemini-2.5-pro",
            vec![
                ChatMessage::user("Weather in Paris and Tokyo?"),
                ChatMessage::assistant_tool_calls(
                    "",
                    vec![
                        ToolCall::new("get_weather", json!({"city": "Paris"})).with_id("call_1"),
                        ToolCall::new("get_weather", json!({"city": "Tokyo"})).with_id("call_2"),
                    ],
                ),
                ChatMessage::tool_result("call_1", "get_weather", r#"{"temp":18}"#),
                ChatMessage::tool_result("call_2", "get_weather", r#"{"temp":24}"#),
            ],
        );

        let body = build_gemini_generate_content_request(&req);
        let contents = body
            .get("contents")
            .and_then(Value::as_array)
            .ok_or(ProtocolError::MissingField("contents"))?;
        // Exactly 3 turns: [user, model, single grouped user turn with 2 functionResponse parts]!
        assert_eq!(contents.len(), 3);
        let tool_turn = contents
            .get(2)
            .ok_or(ProtocolError::MissingField("contents[2]"))?;
        assert_eq!(tool_turn.get("role"), Some(&json!("user")));
        let parts = tool_turn
            .get("parts")
            .and_then(Value::as_array)
            .ok_or(ProtocolError::MissingField("parts"))?;
        assert_eq!(parts.len(), 2);
        assert_eq!(
            parts
                .first()
                .and_then(|p| p.get("functionResponse"))
                .and_then(|fr| fr.get("id")),
            Some(&json!("call_1"))
        );
        assert_eq!(
            parts
                .get(1)
                .and_then(|p| p.get("functionResponse"))
                .and_then(|fr| fr.get("id")),
            Some(&json!("call_2"))
        );
        Ok(())
    }

    #[test]
    fn gemini_returns_valid_response_with_finish_reason_when_parts_have_no_text()
    -> Result<(), ProtocolError> {
        for (wire, expected) in [
            ("MAX_TOKENS", FinishReason::Length),
            ("SAFETY", FinishReason::Safety),
            ("RECITATION", FinishReason::Recitation),
        ] {
            let raw = json!({
                "candidates": [{
                    "finishReason": wire,
                    "content": { "role": "model", "parts": [] }
                }]
            })
            .to_string();
            let parsed = parse_gemini_generate_content_response(&raw)?;
            assert_eq!(parsed.text(), None);
            assert!(parsed.tool_calls().is_empty());
            assert_eq!(parsed.finish_reason(), Some(&expected));
        }

        // Thinking + thoughtSignature + usage + stateful stream decoder
        let schema = JsonSchemaSpec::new(
            "summary",
            json!({ "type": "OBJECT", "properties": { "ok": { "type": "BOOLEAN" } } }),
        )
        .with_gemini_schema_field(GeminiSchemaField::ResponseJsonSchema);
        let req = ChatCompletionRequest::new("gemini-2.5-pro", vec![ChatMessage::user("Hi")])
            .with_thinking(
                ThinkingConfig::new()
                    .with_level(ThinkingLevel::High)
                    .with_budget_tokens(2048)
                    .with_include_thoughts(false),
            )
            .with_response_schema(schema);
        let body = build_gemini_generate_content_request(&req);
        assert_eq!(
            body.get("generationConfig")
                .and_then(|g| g.get("thinkingConfig")),
            Some(&json!({
                "thinkingLevel": "HIGH",
                "thinkingBudget": 2048,
                "includeThoughts": false
            }))
        );

        let raw_resp = json!({
            "candidates": [{
                "finishReason": "STOP",
                "content": {
                    "role": "model",
                    "parts": [
                        { "text": "internal thought", "thought": true },
                        { "text": "```json\r\n{\"ok\":true}\r\n```" },
                        {
                            "functionCall": { "name": "notify", "args": { "level": "info" } },
                            "thoughtSignature": "opaque-sig-2"
                        }
                    ]
                }
            }],
            "usageMetadata": {
                "promptTokenCount": 80,
                "candidatesTokenCount": 12,
                "totalTokenCount": 142,
                "cachedContentTokenCount": 60,
                "thoughtsTokenCount": 50
            }
        })
        .to_string();

        let parsed = parse_gemini_generate_content_response(&raw_resp)?;
        assert_eq!(parsed.stripped_json_text(), Some("{\"ok\":true}"));
        let first_tc = parsed
            .tool_calls()
            .first()
            .ok_or(ProtocolError::MissingField("tool_calls[0]"))?;
        assert_eq!(first_tc.thought_signature(), Some("opaque-sig-2"));

        let mut decoder = GeminiStreamDecoder::new();
        let mut events = Vec::new();
        decoder.decode_frame(&SseDataFrame::data(raw_resp.clone()), &mut events)?;
        decoder.decode_frame(&SseDataFrame::data(raw_resp), &mut events)?;
        assert_eq!(decoder.next_tool_idx(), 2);
        if let Some(StreamEvent::Delta(d)) = events.first() {
            assert_eq!(strip_json_fence(d.text()), "{\"ok\":true}");
            assert_eq!(d.tool_calls().first().map(ToolCallDelta::index), Some(0));
        }
        if let Some(StreamEvent::Delta(d)) = events.get(1) {
            assert_eq!(d.tool_calls().first().map(ToolCallDelta::index), Some(1));
        }
        Ok(())
    }
}

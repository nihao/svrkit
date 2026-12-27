//! Pure Google Gemini (AI Studio & Vertex AI) `generateContent` / `streamGenerateContent` wire
//! protocol codec, builders, parsers, and URL resolution.

use serde_json::{Map, Value, json};
use svrkit_http::HttpBaseUrl;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, ContentPart, GeminiSchemaField,
    JsonSchemaSpec, LlmProvider, ProtocolError, StreamDelta, StreamEvent, TokenUsage, ToolCall,
    ToolCallDelta, ToolChoice,
};
use crate::codec::{LlmWireCodec, PreparedProviderRequest, ProviderAuthScheme};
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
            resolve_gemini_stream_generate_content_url(base_url.as_str(), &request.model)?
        } else {
            resolve_gemini_generate_content_url(base_url.as_str(), &request.model)?
        };
        let query_params = if stream {
            vec![("alt".to_owned(), "sse".to_owned())]
        } else {
            Vec::new()
        };
        Ok(PreparedProviderRequest {
            url,
            query_params,
            extra_headers: Vec::new(),
            auth_scheme: self.auth_scheme,
            body: build_gemini_generate_content_request(request),
        })
    }

    fn decode_response(&self, raw_json: &str) -> Result<ChatCompletionResponse, ProtocolError> {
        parse_gemini_generate_content_response(raw_json)
    }

    fn decode_sse_frame(&self, frame: &SseDataFrame) -> Result<Option<StreamEvent>, ProtocolError> {
        parse_gemini_sse_data(frame)
    }

    fn decode_sse_frame_stateful(
        &self,
        frame: &SseDataFrame,
        next_tool_idx: &mut usize,
    ) -> Result<Option<StreamEvent>, ProtocolError> {
        parse_gemini_sse_data_with_tool_index(frame, next_tool_idx)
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
                let mut parts = Vec::new();
                if !msg.content.is_empty() || msg.parts.is_empty() {
                    parts.push(json!({ "text": msg.content }));
                }
                for part in &msg.parts {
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

                    let mut part = Map::new();
                    part.insert("functionCall".to_owned(), Value::Object(fc));
                    if let Some(sig) = &call.thought_signature {
                        part.insert("thoughtSignature".to_owned(), Value::String(sig.clone()));
                    }
                    parts.push(Value::Object(part));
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

    if let Some(choice) = &req.tool_choice {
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
    if let Some(temp) = req.temperature {
        gen_cfg.insert("temperature".to_owned(), json!(temp));
    }
    if let Some(max_tokens) = req.max_tokens {
        gen_cfg.insert("maxOutputTokens".to_owned(), json!(max_tokens));
    }
    if let Some(thinking) = &req.thinking
        && !thinking.is_empty()
    {
        let mut thinking_cfg = Map::new();
        if let Some(level) = thinking.level {
            thinking_cfg.insert(
                "thinkingLevel".to_owned(),
                Value::String(level.as_str().to_owned()),
            );
        }
        if let Some(budget) = thinking.budget_tokens {
            thinking_cfg.insert("thinkingBudget".to_owned(), json!(budget));
        }
        if let Some(include_thoughts) = thinking.include_thoughts {
            thinking_cfg.insert("includeThoughts".to_owned(), Value::Bool(include_thoughts));
        }
        gen_cfg.insert("thinkingConfig".to_owned(), Value::Object(thinking_cfg));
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

fn parse_gemini_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usageMetadata")?.as_object()?;
    Some(TokenUsage {
        prompt_tokens: usage.get("promptTokenCount").and_then(Value::as_u64),
        completion_tokens: usage.get("candidatesTokenCount").and_then(Value::as_u64),
        total_tokens: usage.get("totalTokenCount").and_then(Value::as_u64),
        cached_tokens: usage.get("cachedContentTokenCount").and_then(Value::as_u64),
        reasoning_tokens: usage.get("thoughtsTokenCount").and_then(Value::as_u64),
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
                let thought_signature = part
                    .get("thoughtSignature")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                    thought_signature,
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

/// Parses a Gemini `streamGenerateContent` SSE `data:` frame into a [`StreamEvent`].
///
/// For multi-frame streams that may emit multiple `functionCall` parts across separate SSE frames,
/// use [`parse_gemini_sse_data_with_tool_index`] so tool-call indices advance monotonically across
/// frames instead of colliding at index `0`.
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
                    let thought_signature = part
                        .get("thoughtSignature")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    let index = *next_tool_idx;
                    *next_tool_idx = next_tool_idx.saturating_add(1);
                    delta.tool_calls.push(ToolCallDelta {
                        index,
                        id,
                        name: Some(name),
                        arguments_delta: String::new(),
                        arguments_value: Some(args),
                        thought_signature,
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

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, ThinkingConfig, ThinkingLevel, strip_json_fence};

    #[test]
    fn gemini_and_vertex_ai_url_resolution() {
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://generativelanguage.googleapis.com",
                "gemini-2.0-flash",
            )
            .expect("ai studio root")
            .as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent"
        );
        assert_eq!(
            resolve_gemini_stream_generate_content_url(
                "https://generativelanguage.googleapis.com/v1beta/",
                "models/gemini-2.0-flash",
            )
            .expect("ai studio v1beta")
            .as_str(),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:streamGenerateContent"
        );

        // Vertex AI project + location base URL
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://us-central1-aiplatform.googleapis.com/v1/projects/my-proj/locations/us-central1",
                "gemini-2.5-pro",
            )
            .expect("vertex location url")
            .as_str(),
            "https://us-central1-aiplatform.googleapis.com/v1/projects/my-proj/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent"
        );

        // Vertex AI /publishers/google base URL (including Express mode)
        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://aiplatform.googleapis.com/v1/publishers/google",
                "publishers/google/models/gemini-2.5-flash",
            )
            .expect("vertex publishers/google url")
            .as_str(),
            "https://aiplatform.googleapis.com/v1/publishers/google/models/gemini-2.5-flash:generateContent"
        );

        // Vertex AI /publishers/google/models base URL
        assert_eq!(
            resolve_gemini_stream_generate_content_url(
                "https://aiplatform.googleapis.com/v1beta1/projects/p/locations/global/publishers/google/models",
                "gemini-2.5-flash",
            )
            .expect("vertex models url")
            .as_str(),
            "https://aiplatform.googleapis.com/v1beta1/projects/p/locations/global/publishers/google/models/gemini-2.5-flash:streamGenerateContent"
        );

        assert_eq!(
            resolve_gemini_generate_content_url(
                "https://generativelanguage.googleapis.com",
                "../evil"
            ),
            Err(ProtocolError::InvalidModel)
        );
    }

    #[test]
    fn gemini_thinking_thought_signature_tool_choice_and_usage_round_trip() {
        let schema = JsonSchemaSpec::new(
            "summary",
            json!({ "type": "OBJECT", "properties": { "ok": { "type": "BOOLEAN" } } }),
        )
        .with_gemini_schema_field(GeminiSchemaField::ResponseJsonSchema);

        let req = ChatCompletionRequest::new(
            "gemini-2.5-pro",
            vec![
                ChatMessage::system("System rule"),
                ChatMessage::user("Hi"),
                ChatMessage::assistant_tool_calls(
                    "",
                    vec![
                        ToolCall::new("get_time", json!({"tz": "UTC"}))
                            .with_thought_signature("opaque-sig-1"),
                    ],
                ),
                ChatMessage::tool_result("call_1", "get_time", r#"{"iso":"2026-01-01T00:00:00Z"}"#),
            ],
        )
        .with_max_tokens(128)
        .with_thinking(
            ThinkingConfig::new()
                .with_level(ThinkingLevel::High)
                .with_budget_tokens(2048)
                .with_include_thoughts(false),
        )
        .with_tool_choice(ToolChoice::None)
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
            body["contents"][1]["parts"][0]["thoughtSignature"],
            "opaque-sig-1"
        );
        assert_eq!(
            body["contents"][2]["parts"][0]["functionResponse"]["response"]["iso"],
            "2026-01-01T00:00:00Z"
        );
        assert_eq!(body["toolConfig"]["functionCallingConfig"]["mode"], "NONE");
        assert_eq!(
            body["generationConfig"]["thinkingConfig"],
            json!({
                "thinkingLevel": "HIGH",
                "thinkingBudget": 2048,
                "includeThoughts": false
            })
        );
        assert_eq!(
            body["generationConfig"]["responseMimeType"],
            "application/json"
        );
        assert!(body["generationConfig"]["responseJsonSchema"].is_object());

        // Response with fenced JSON, thought part filtered, functionCall + thoughtSignature, and usage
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

        let parsed = parse_gemini_generate_content_response(&raw_resp).expect("gemini response");
        assert_eq!(parsed.stripped_json_text(), Some("{\"ok\":true}"));
        assert_eq!(parsed.tool_calls.len(), 1);
        assert_eq!(parsed.tool_calls[0].name, "notify");
        assert_eq!(parsed.tool_calls[0].arguments, json!({"level": "info"}));
        assert_eq!(
            parsed.tool_calls[0].thought_signature.as_deref(),
            Some("opaque-sig-2")
        );
        let usage = parsed.usage.as_ref().expect("usage");
        assert_eq!(usage.total_tokens, Some(142));
        assert_eq!(usage.cached_tokens, Some(60));
        assert_eq!(usage.reasoning_tokens, Some(50));

        // Streaming chunk preserves thoughtSignature + usage
        let sse_event = parse_gemini_sse_data(&SseDataFrame::Data(raw_resp))
            .expect("gemini sse")
            .expect("delta");
        match sse_event {
            StreamEvent::Delta(delta) => {
                assert_eq!(strip_json_fence(&delta.text), "{\"ok\":true}");
                assert_eq!(delta.tool_calls.len(), 1);
                assert_eq!(delta.tool_calls[0].name.as_deref(), Some("notify"));
                assert_eq!(
                    delta.tool_calls[0].thought_signature.as_deref(),
                    Some("opaque-sig-2")
                );
                assert_eq!(
                    delta.usage.as_ref().and_then(|u| u.reasoning_tokens),
                    Some(50)
                );
            }
            StreamEvent::Done => panic!("expected delta"),
        }
    }
}

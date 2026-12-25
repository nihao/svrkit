//! Pure Google Gemini `generateContent` / `streamGenerateContent` wire protocol builders,
//! parsers, and URL resolution.

use serde_json::{Map, Value, json};
use svrkit_http_client::HttpBaseUrl;

use crate::chat::{
    ChatCompletionRequest, ChatCompletionResponse, ChatRole, GeminiSchemaField, JsonSchemaSpec,
    ProtocolError, StreamDelta, StreamEvent, TokenUsage, ToolCall, ToolCallDelta,
};
use crate::sse::SseDataFrame;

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
) -> Result<HttpBaseUrl, ProtocolError> {
    let clean = HttpBaseUrl::parse(base_url.trim())?;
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

/// Resolves a clean base URL and model name into a Gemini `:generateContent` [`HttpBaseUrl`].
pub fn resolve_gemini_generate_content_url(
    base_url: &str,
    model: &str,
) -> Result<HttpBaseUrl, ProtocolError> {
    resolve_gemini_action_url(base_url, model, "generateContent")
}

/// Resolves a clean base URL and model name into a Gemini `:streamGenerateContent` [`HttpBaseUrl`].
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

fn parse_gemini_usage(root: &Value) -> Option<TokenUsage> {
    let usage = root.get("usageMetadata")?.as_object()?;
    Some(TokenUsage {
        prompt_tokens: usage.get("promptTokenCount").and_then(Value::as_u64),
        completion_tokens: usage.get("candidatesTokenCount").and_then(Value::as_u64),
        total_tokens: usage.get("totalTokenCount").and_then(Value::as_u64),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::{ChatMessage, strip_json_fence};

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

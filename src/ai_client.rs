//! Safe async OpenAI-compatible HTTP/HTTPS client with explicit `rustls` ring provider,
//! streaming response size limits, secret redaction, and choice extraction helpers.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::config::SecretString;

/// Default per-request timeout for AI completions (`12s`).
pub const DEFAULT_AI_TIMEOUT: Duration = Duration::from_secs(12);
/// Default maximum response body size (`4 MiB`).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const MAX_ERROR_BODY_PREVIEW_CHARS: usize = 256;
const MAX_ERROR_BODY_READ_BYTES: usize = 4096;

/// Errors returned by [`AiClient`] and OpenAI-compatible response parsing helpers.
#[derive(Debug, thiserror::Error)]
pub enum AiClientError {
    #[error("invalid AI endpoint URL: {0}")]
    InvalidUrl(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("AI request timed out after {timeout:?}")]
    Timeout { timeout: Duration },
    #[error("AI transport error: {0}")]
    Transport(String),
    #[error("AI response exceeded maximum size of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },
    #[error("AI upstream returned HTTP {status}: {body_preview}")]
    HttpStatus { status: u16, body_preview: String },
    #[error("AI response body is not valid UTF-8")]
    InvalidUtf8,
    #[error("AI response JSON parse error: {0}")]
    InvalidJson(String),
    #[error("AI response contained no choices or empty content")]
    EmptyChoices,
}

fn validate_http_url(url: &str) -> Result<&str, AiClientError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .ok_or_else(|| {
            AiClientError::InvalidUrl(format!(
                "URL must start with http:// or https://, got `{trimmed}`"
            ))
        })?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty()
        || host.bytes().any(|b| !(0x21..=0x7e).contains(&b))
        || trimmed.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(AiClientError::InvalidUrl(format!(
            "URL host is missing or contains invalid characters: `{trimmed}`"
        )));
    }
    Ok(trimmed)
}

/// Resolves a base URL into an OpenAI-compatible `/chat/completions` endpoint URL.
///
/// Trims trailing `/`, validates `http://` or `https://` with a non-empty host, and appends
/// `/chat/completions` unless the URL already ends with `/chat/completions`.
pub fn resolve_chat_completions_url(base_url: &str) -> Result<String, AiClientError> {
    let trimmed = validate_http_url(base_url)?.trim_end_matches('/');
    // Re-validate after trimming trailing slashes in case input was `https:///`
    let _ = validate_http_url(trimmed)?;
    if trimmed.ends_with("/chat/completions") {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("{trimmed}/chat/completions"))
    }
}

/// Strips optional Markdown code fences (```` ```json ... ``` ```` or ```` ``` ... ``` ````)
/// surrounding a JSON payload.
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

/// Extracts `choices[0].message.content` from a raw chat completions JSON string.
pub fn extract_first_choice_content(raw_json: &str) -> Result<Value, AiClientError> {
    let parsed: Value = serde_json::from_str(raw_json)
        .map_err(|err| AiClientError::InvalidJson(err.to_string()))?;
    let content = parsed
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|msg| msg.get("content"))
        .filter(|value| !value.is_null())
        .ok_or(AiClientError::EmptyChoices)?;
    Ok(content.clone())
}

/// Extracts text content from `choices[0].message.content`, supporting:
/// - `Value::String` (with [`strip_json_fence`] applied),
/// - `Value::Object` (serialized back to compact JSON),
/// - `Value::Array` of content parts containing `"text"` string fields (joined and fence-stripped).
pub fn extract_first_choice_text(raw_json: &str) -> Result<String, AiClientError> {
    let content = extract_first_choice_content(raw_json)?;
    match content {
        Value::String(text) => {
            let cleaned = strip_json_fence(&text);
            if cleaned.is_empty() {
                Err(AiClientError::EmptyChoices)
            } else {
                Ok(cleaned.to_owned())
            }
        }
        Value::Object(_) => serde_json::to_string(&content)
            .map_err(|err| AiClientError::InvalidJson(err.to_string())),
        Value::Array(parts) => {
            let mut combined = String::new();
            for part in &parts {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    combined.push_str(text);
                } else if let Some(text) = part.as_str() {
                    combined.push_str(text);
                }
            }
            let cleaned = strip_json_fence(&combined);
            if cleaned.is_empty() {
                Err(AiClientError::EmptyChoices)
            } else {
                Ok(cleaned.to_owned())
            }
        }
        _ => Err(AiClientError::EmptyChoices),
    }
}

fn redact_transport_error(err: reqwest::Error, secret: &str) -> String {
    let raw = err.without_url().to_string();
    if secret.is_empty() {
        raw
    } else {
        raw.replace(secret, "[REDACTED]")
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

/// Async OpenAI-compatible HTTP/HTTPS client configured with an explicit `rustls` `ring`
/// `CryptoProvider` and Mozilla `webpki-roots` trust anchors so it never panics when the host
/// binary has not installed a process-global `rustls::crypto::CryptoProvider`.
#[derive(Clone)]
pub struct AiClient {
    client: reqwest::Client,
    endpoint_url: String,
    api_key: SecretString,
    timeout: Duration,
    max_response_bytes: usize,
}

impl fmt::Debug for AiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiClient")
            .field("endpoint_url", &self.endpoint_url)
            .field("api_key", &self.api_key)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl AiClient {
    /// Constructs a new [`AiClient`] targeting `base_url` with bearer credential `api_key`.
    pub fn new(base_url: impl Into<String>, api_key: SecretString) -> Result<Self, AiClientError> {
        let base_url = base_url.into();
        let endpoint_url = resolve_chat_completions_url(&base_url)?;

        #[expect(
            deprecated,
            reason = "ring provider is explicitly used for portable cmake-free TLS without global CryptoProvider installation"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let root_store = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls_config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| AiClientError::TlsConfig(err.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(tls_config)
            .build()
            .map_err(|err| AiClientError::TlsConfig(err.to_string()))?;

        Ok(Self {
            client,
            endpoint_url,
            api_key,
            timeout: DEFAULT_AI_TIMEOUT,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        })
    }

    /// Overrides the default per-request timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the maximum allowed response body size in bytes.
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Returns the resolved `/chat/completions` endpoint URL.
    #[must_use]
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Sends a JSON `POST` request to the resolved chat completions endpoint.
    pub async fn post_json(&self, body: &Value) -> Result<String, AiClientError> {
        self.post_json_to(&self.endpoint_url, body, None).await
    }

    /// Sends a JSON `POST` request to an explicit `url` with an optional timeout override,
    /// reading the response body incrementally while enforcing `max_response_bytes`.
    pub async fn post_json_to(
        &self,
        url: &str,
        body: &Value,
        timeout_override: Option<Duration>,
    ) -> Result<String, AiClientError> {
        let target_url = validate_http_url(url)?.to_owned();
        let timeout = timeout_override.unwrap_or(self.timeout);
        let max_bytes = self.max_response_bytes;
        let secret = self.api_key.expose_secret().to_owned();

        let payload =
            serde_json::to_vec(body).map_err(|err| AiClientError::InvalidJson(err.to_string()))?;

        let fut = async move {
            let mut resp = self
                .client
                .post(&target_url)
                .bearer_auth(&secret)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(reqwest::header::ACCEPT, "application/json")
                .body(payload)
                .send()
                .await
                .map_err(|err| {
                    if err.is_timeout() {
                        AiClientError::Timeout { timeout }
                    } else {
                        AiClientError::Transport(redact_transport_error(err, &secret))
                    }
                })?;

            let status = resp.status();
            if status.is_success() {
                if let Some(len) = resp.content_length()
                    && len > u64::try_from(max_bytes).unwrap_or(u64::MAX)
                {
                    return Err(AiClientError::ResponseTooLarge { max_bytes });
                }

                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    if err.is_timeout() {
                        AiClientError::Timeout { timeout }
                    } else {
                        AiClientError::Transport(redact_transport_error(err, &secret))
                    }
                })? {
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(AiClientError::ResponseTooLarge { max_bytes });
                    }
                    buf.extend_from_slice(&chunk);
                }

                String::from_utf8(buf).map_err(|_| AiClientError::InvalidUtf8)
            } else {
                let preview_cap = max_bytes.min(MAX_ERROR_BODY_READ_BYTES);
                let mut buf = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    if err.is_timeout() {
                        AiClientError::Timeout { timeout }
                    } else {
                        AiClientError::Transport(redact_transport_error(err, &secret))
                    }
                })? {
                    let remaining = preview_cap.saturating_sub(buf.len());
                    if remaining == 0 {
                        break;
                    }
                    let take = chunk.len().min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if buf.len() >= preview_cap {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let body_preview = truncate_chars(&text, MAX_ERROR_BODY_PREVIEW_CHARS);
                Err(AiClientError::HttpStatus {
                    status: status.as_u16(),
                    body_preview,
                })
            }
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| AiClientError::Timeout { timeout })?
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn resolve_url_and_strip_fence_and_extract_choices_handle_all_shapes() {
        assert_eq!(
            resolve_chat_completions_url("https://api.example.com/v1/").expect("valid url"),
            "https://api.example.com/v1/chat/completions"
        );
        assert_eq!(
            resolve_chat_completions_url("http://127.0.0.1:8080/v1/chat/completions/")
                .expect("valid url"),
            "http://127.0.0.1:8080/v1/chat/completions"
        );
        assert!(matches!(
            resolve_chat_completions_url("ftp://api.example.com"),
            Err(AiClientError::InvalidUrl(_))
        ));
        assert!(matches!(
            resolve_chat_completions_url("https:///only-path"),
            Err(AiClientError::InvalidUrl(_))
        ));

        assert_eq!(
            strip_json_fence("```json\n{\"ok\":true}\n```"),
            "{\"ok\":true}"
        );
        assert_eq!(strip_json_fence("```\n[1, 2]\n```"), "[1, 2]");
        assert_eq!(strip_json_fence("  {\"plain\":1}  "), "{\"plain\":1}");
        assert_eq!(strip_json_fence("```json\nunclosed"), "```json\nunclosed");

        // String choice with fence
        let str_resp = json!({
            "choices": [{
                "message": { "content": "```json\n{\"score\":99}\n```" }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&str_resp).expect("string choice"),
            "{\"score\":99}"
        );

        // Object choice
        let obj_resp = json!({
            "choices": [{
                "message": { "content": { "answer": "yes" } }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&obj_resp).expect("object choice"),
            "{\"answer\":\"yes\"}"
        );

        // Array of content parts
        let arr_resp = json!({
            "choices": [{
                "message": {
                    "content": [
                        { "type": "text", "text": "```json\n{\"a\":" },
                        { "type": "text", "text": "1}\n```" }
                    ]
                }
            }]
        })
        .to_string();
        assert_eq!(
            extract_first_choice_text(&arr_resp).expect("array choice"),
            "{\"a\":1}"
        );

        assert!(matches!(
            extract_first_choice_text(r#"{"choices":[]}"#),
            Err(AiClientError::EmptyChoices)
        ));
        assert!(matches!(
            extract_first_choice_text("not-json"),
            Err(AiClientError::InvalidJson(_))
        ));
    }

    #[test]
    fn ai_client_builds_without_global_crypto_provider_and_redacts_debug() {
        let client = AiClient::new(
            "https://api.openai.com/v1",
            SecretString::from_str_value("sk-secret-key-xyz"),
        )
        .expect("client builds cleanly without global CryptoProvider::install_default");

        let debug = format!("{client:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("sk-secret-key-xyz"));
        assert_eq!(
            client.endpoint_url(),
            "https://api.openai.com/v1/chat/completions"
        );
    }

    async fn spawn_mock_http_server(
        raw_response: Vec<u8>,
        delay: Duration,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut req_buf = vec![0_u8; 4096];
            let n = stream.read(&mut req_buf).await.expect("read");
            let req_text = String::from_utf8_lossy(&req_buf[..n]).into_owned();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let _ = stream.write_all(&raw_response).await;
            let _ = stream.shutdown().await;
            req_text
        });
        (format!("http://{addr}/v1"), handle)
    }

    #[tokio::test]
    async fn ai_client_posts_json_and_reads_chunked_response() {
        let body = r#"{"choices":[{"message":{"content":"hello world"}}]}"#;
        let chunk1 = &body[..20];
        let chunk2 = &body[20..];
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk1.len(),
            chunk1,
            chunk2.len(),
            chunk2
        );
        let (base_url, server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let client =
            AiClient::new(base_url, SecretString::from_str_value("sk-test-token")).expect("client");
        let raw = client
            .post_json(&json!({ "model": "gpt-test", "messages": [] }))
            .await
            .expect("post_json succeeded");
        assert_eq!(
            extract_first_choice_text(&raw).expect("choice text"),
            "hello world"
        );

        let received_req = server.await.expect("server join");
        assert!(received_req.contains("POST /v1/chat/completions HTTP/1.1"));
        assert!(
            received_req
                .to_ascii_lowercase()
                .contains("authorization: bearer sk-test-token")
        );
    }

    #[tokio::test]
    async fn ai_client_enforces_max_response_bytes_on_streamed_chunks() {
        let big = "a".repeat(256);
        let raw_resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            big.len(),
            big
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let client = AiClient::new(base_url, SecretString::from_str_value("sk-test"))
            .expect("client")
            .with_max_response_bytes(64);

        let err = client
            .post_json(&json!({}))
            .await
            .expect_err("response too large");
        assert!(matches!(
            err,
            AiClientError::ResponseTooLarge { max_bytes: 64 }
        ));
    }

    #[tokio::test]
    async fn ai_client_truncates_non_200_error_preview_safely_and_handles_timeout() {
        // Non-200 with multibyte UTF-8 characters exceeding 256 chars
        let err_body = "é".repeat(400);
        let raw_resp = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        let (base_url, _server) =
            spawn_mock_http_server(raw_resp.into_bytes(), Duration::ZERO).await;

        let client =
            AiClient::new(base_url, SecretString::from_str_value("sk-test")).expect("client");
        let err = client.post_json(&json!({})).await.expect_err("429 error");
        match err {
            AiClientError::HttpStatus {
                status,
                body_preview,
            } => {
                assert_eq!(status, 429);
                assert_eq!(body_preview.chars().count(), 256);
            }
            other => panic!("expected HttpStatus, got {other:?}"),
        }

        // Timeout handling
        let ok_resp =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec();
        let (slow_url, _slow_server) =
            spawn_mock_http_server(ok_resp, Duration::from_millis(200)).await;
        let fast_client = AiClient::new(slow_url, SecretString::from_str_value("sk-test"))
            .expect("client")
            .with_timeout(Duration::from_millis(30));

        let timeout_err = fast_client
            .post_json(&json!({}))
            .await
            .expect_err("must time out");
        assert!(matches!(timeout_err, AiClientError::Timeout { .. }));
    }
}

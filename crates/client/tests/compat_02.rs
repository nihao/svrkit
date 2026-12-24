//! External compilation & compatibility regression tests for 0.2 `svrkit_client::ai_client` APIs.

use std::fmt::Debug;
use std::time::Duration;

use serde_json::{Value, json};
use svrkit_client::ai_client::{
    AiCallError, AiClient, AiClientError, DEFAULT_AI_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    extract_first_choice_content, extract_first_choice_text, resolve_chat_completions_url,
    strip_json_fence,
};
use svrkit_client::{
    AiProvider, ChatCompletionRequest, ChatMessage, JsonTransport, MockResponse, ProtocolError,
    TransportConfig, TransportError,
};
use svrkit_config::SecretString;
use svrkit_runtime::cancel::CancelToken;

/// Exhaustively matches all 9 variants of 0.2 `AiClientError` with NO wildcard `_` arm.
/// Adding a variant or `#[non_exhaustive]` to `AiClientError` will break compilation here.
fn classify_legacy_error(err: AiClientError) -> &'static str {
    match err {
        AiClientError::InvalidUrl(_msg) => "invalid_url",
        AiClientError::TlsConfig(_msg) => "tls_config",
        AiClientError::Timeout { timeout: _ } => "timeout",
        AiClientError::Transport(_msg) => "transport",
        AiClientError::ResponseTooLarge { max_bytes: _ } => "response_too_large",
        AiClientError::HttpStatus {
            status: _,
            body_preview: _,
        } => "http_status",
        AiClientError::InvalidUtf8 => "invalid_utf8",
        AiClientError::InvalidJson(_msg) => "invalid_json",
        AiClientError::EmptyChoices => "empty_choices",
    }
}

fn assert_02_traits<T: Clone + Debug + Send + Sync + 'static>() {}
fn assert_error_traits<E: std::error::Error + Debug + Send + Sync + 'static>() {}

#[test]
fn ai_client_02_exhaustive_error_and_api_signatures_remain_compatible() {
    assert_02_traits::<AiClient>();
    assert_error_traits::<AiClientError>();
    assert_error_traits::<AiCallError>();

    assert_eq!(DEFAULT_AI_TIMEOUT, Duration::from_secs(12));
    assert_eq!(DEFAULT_MAX_RESPONSE_BYTES, 4 * 1024 * 1024);

    assert_eq!(
        classify_legacy_error(AiClientError::InvalidUrl(String::new())),
        "invalid_url"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::TlsConfig(String::new())),
        "tls_config"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::Timeout {
            timeout: Duration::from_secs(1),
        }),
        "timeout"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::Transport(String::new())),
        "transport"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::ResponseTooLarge { max_bytes: 1 }),
        "response_too_large"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::HttpStatus {
            status: 500,
            body_preview: String::new(),
        }),
        "http_status"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::InvalidUtf8),
        "invalid_utf8"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::InvalidJson(String::new())),
        "invalid_json"
    );
    assert_eq!(
        classify_legacy_error(AiClientError::EmptyChoices),
        "empty_choices"
    );

    let url = resolve_chat_completions_url("https://api.example.com/v1").unwrap();
    assert_eq!(url, "https://api.example.com/v1/chat/completions");
    assert_eq!(strip_json_fence("```json\n{}\n```"), "{}");

    let sample = json!({ "choices": [{ "message": { "content": "ok" } }] }).to_string();
    assert_eq!(
        extract_first_choice_content(&sample).unwrap(),
        Value::String("ok".to_owned())
    );
    assert_eq!(extract_first_choice_text(&sample).unwrap(), "ok");

    let client = AiClient::new(
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-compat-secret"),
    )
    .unwrap()
    .with_timeout(Duration::from_secs(5))
    .with_max_response_bytes(1024);
    assert_eq!(
        client.endpoint_url(),
        "https://api.example.com/v1/chat/completions"
    );
    assert!(!format!("{client:?}").contains("sk-compat-secret"));

    // Compile-time check for 0.2 async method signatures (without executing network I/O)
    let _check_post_json = |c: &'static AiClient, body: &'static Value| async move {
        let _: Result<String, AiClientError> = c.post_json(body).await;
        let _: Result<String, AiClientError> = c
            .post_json_to("https://api.example.com/v1/chat/completions", body, None)
            .await;
    };
}

#[tokio::test]
async fn new_multi_protocol_api_uses_structured_ai_call_error_for_cancel_and_protocol() {
    let transport = JsonTransport::from_handler(TransportConfig::default(), |_req| async {
        MockResponse::json(200, &json!({ "choices": [] }))
    });
    let client = AiClient::with_transport(
        "https://api.example.com/v1",
        SecretString::from_str_value("sk-secret-key"),
        AiProvider::OpenAiChat,
        transport,
    )
    .unwrap();

    let req = ChatCompletionRequest::new("model-x", vec![ChatMessage::user("hi")]);

    let token = CancelToken::new();
    token.cancel();
    let cancel_err = client
        .complete(&req, Some(token))
        .await
        .expect_err("must cancel");
    assert!(cancel_err.is_cancelled());
    assert_eq!(
        cancel_err,
        AiCallError::Transport(TransportError::Cancelled)
    );

    let proto_err = client
        .complete(&req, None)
        .await
        .expect_err("empty choices must surface ProtocolError");
    assert_eq!(
        proto_err,
        AiCallError::Protocol(ProtocolError::EmptyResponse)
    );
}

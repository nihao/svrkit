//! Pluggable HTTP Email API channel provider (`Resend`, `Postmark`, or custom [`EmailApiCodec`])
//! supporting dual plain-text + HTML bodies and HTTP `429 Retry-After` parsing.

use core::fmt;
use std::sync::Arc;

use serde_json::{Value, json};
use svrkit_core::{Clock as _, SecretString};
use svrkit_http::OutboundUrlPolicy;
use svrkit_http_client::{HttpBaseUrl, HttpClient, RequestOptions};
use svrkit_notify::{
    ChannelKind, NotificationChannel, NotificationDeliveryResult, NotificationError,
    NotificationMessage,
};
use svrkit_runtime::EpochClock;

use crate::error::post_json_raw_text;

/// Pluggable wire codec for HTTP Email API providers.
pub trait EmailApiCodec: Send + Sync {
    /// Stable provider identifier (for example `"email-resend"`).
    fn provider_name(&self) -> &str;

    /// Builds the provider-specific JSON request body from a [`NotificationMessage`].
    fn build_request_body(
        &self,
        from: &str,
        message: &NotificationMessage,
    ) -> Result<Value, NotificationError>;

    /// Attaches provider-specific authentication and idempotency headers to `options`.
    fn apply_auth_headers(
        &self,
        api_key: &SecretString,
        message: &NotificationMessage,
        options: RequestOptions,
    ) -> RequestOptions;

    /// Extracts an optional provider message ID from the JSON response body.
    fn extract_message_id(&self, response_body: &str) -> Option<String> {
        let parsed: Value = serde_json::from_str(response_body).ok()?;
        parsed
            .get("id")
            .or_else(|| parsed.get("MessageID"))
            .and_then(Value::as_str)
            .map(str::to_owned)
    }
}

/// Built-in [`EmailApiCodec`] for Resend (`POST /emails`, `Authorization: Bearer <key>`).
///
/// Always sends `text` and includes `html` whenever [`NotificationMessage::html_body`] is present.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResendEmailCodec;

impl EmailApiCodec for ResendEmailCodec {
    fn provider_name(&self) -> &str {
        "email-resend"
    }

    fn build_request_body(
        &self,
        from: &str,
        message: &NotificationMessage,
    ) -> Result<Value, NotificationError> {
        let mut payload = json!({
            "from": from,
            "to": [message.recipient()],
            "subject": message.subject(),
            "text": message.text_body(),
        });
        if let Some(html) = message.html_body()
            && let Some(map) = payload.as_object_mut()
        {
            map.insert("html".to_owned(), json!(html));
        }
        Ok(payload)
    }

    fn apply_auth_headers(
        &self,
        api_key: &SecretString,
        message: &NotificationMessage,
        mut options: RequestOptions,
    ) -> RequestOptions {
        options = options.with_bearer_token(api_key.clone());
        if let Some(key) = message.dedup_key() {
            options = options.with_header("idempotency-key", key);
        }
        options
    }
}

/// Built-in [`EmailApiCodec`] for Postmark (`POST /email`, `X-Postmark-Server-Token: <key>`).
///
/// Always sends `TextBody` and includes `HtmlBody` whenever [`NotificationMessage::html_body`]
/// is present.
#[derive(Debug, Clone, Copy, Default)]
pub struct PostmarkEmailCodec;

impl EmailApiCodec for PostmarkEmailCodec {
    fn provider_name(&self) -> &str {
        "email-postmark"
    }

    fn build_request_body(
        &self,
        from: &str,
        message: &NotificationMessage,
    ) -> Result<Value, NotificationError> {
        let mut payload = json!({
            "From": from,
            "To": message.recipient(),
            "Subject": message.subject(),
            "TextBody": message.text_body(),
        });
        if let Some(html) = message.html_body()
            && let Some(map) = payload.as_object_mut()
        {
            map.insert("HtmlBody".to_owned(), json!(html));
        }
        Ok(payload)
    }

    fn apply_auth_headers(
        &self,
        api_key: &SecretString,
        _message: &NotificationMessage,
        options: RequestOptions,
    ) -> RequestOptions {
        options.with_secret_header("x-postmark-server-token", api_key.clone())
    }
}

/// Outbound HTTP Email channel parameterized by any [`EmailApiCodec`].
#[derive(Clone)]
pub struct HttpEmailChannel {
    transport: HttpClient,
    endpoint: HttpBaseUrl,
    policy: OutboundUrlPolicy,
    from: String,
    api_key: SecretString,
    codec: Arc<dyn EmailApiCodec>,
    clock: EpochClock,
}

impl fmt::Debug for HttpEmailChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpEmailChannel")
            .field("provider_name", &self.codec.provider_name())
            .field("endpoint_host", &self.endpoint.host())
            .field("from", &self.from)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl HttpEmailChannel {
    /// Constructs a policy-checked HTTP email channel using `codec`.
    pub fn new(
        transport: HttpClient,
        endpoint: HttpBaseUrl,
        policy: OutboundUrlPolicy,
        from: impl Into<String>,
        api_key: SecretString,
        codec: Arc<dyn EmailApiCodec>,
    ) -> Result<Self, NotificationError> {
        policy
            .check_url(endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;
        let from = from.into().trim().to_owned();
        if from.is_empty() || from.chars().any(char::is_control) {
            return Err(NotificationError::InvalidMessage(
                "sender `from` address must be non-empty without control characters".to_owned(),
            ));
        }
        Ok(Self {
            transport,
            endpoint,
            policy,
            from,
            api_key,
            codec,
            clock: EpochClock::system(),
        })
    }

    /// Convenience constructor for the built-in [`ResendEmailCodec`].
    pub fn resend(
        transport: HttpClient,
        endpoint: HttpBaseUrl,
        policy: OutboundUrlPolicy,
        from: impl Into<String>,
        api_key: SecretString,
    ) -> Result<Self, NotificationError> {
        Self::new(
            transport,
            endpoint,
            policy,
            from,
            api_key,
            Arc::new(ResendEmailCodec),
        )
    }

    /// Convenience constructor for the built-in [`PostmarkEmailCodec`].
    pub fn postmark(
        transport: HttpClient,
        endpoint: HttpBaseUrl,
        policy: OutboundUrlPolicy,
        from: impl Into<String>,
        api_key: SecretString,
    ) -> Result<Self, NotificationError> {
        Self::new(
            transport,
            endpoint,
            policy,
            from,
            api_key,
            Arc::new(PostmarkEmailCodec),
        )
    }

    /// Overrides the clock used for RFC 9110 HTTP-date `Retry-After` calculations.
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    /// Returns the configured email API endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &HttpBaseUrl {
        &self.endpoint
    }

    /// Returns the active [`OutboundUrlPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &OutboundUrlPolicy {
        &self.policy
    }

    /// Returns the validated sender address.
    #[must_use]
    pub fn from_address(&self) -> &str {
        &self.from
    }
}

impl NotificationChannel for HttpEmailChannel {
    fn kind(&self) -> ChannelKind {
        ChannelKind::Email
    }

    fn provider_name(&self) -> &str {
        self.codec.provider_name()
    }

    async fn send(
        &self,
        message: &NotificationMessage,
    ) -> Result<NotificationDeliveryResult, NotificationError> {
        self.policy
            .check_url(self.endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;

        let body = self.codec.build_request_body(&self.from, message)?;
        let opts = self
            .codec
            .apply_auth_headers(&self.api_key, message, RequestOptions::new());
        let resp = post_json_raw_text(
            &self.transport,
            self.provider_name(),
            &self.endpoint,
            &body,
            &opts,
            self.clock.now_secs(),
        )
        .await?;

        Ok(NotificationDeliveryResult::sent(
            self.codec.extract_message_id(&resp),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::routing::post;
    use svrkit_core::EpochMs;
    use svrkit_http_client::HttpClientConfig;

    use super::*;

    #[derive(Clone)]
    struct CapturedResend {
        auth: Option<String>,
        idem: Option<String>,
        body: Value,
    }

    #[derive(Clone)]
    struct CapturedPostmark {
        token: Option<String>,
        body: Value,
    }

    #[tokio::test]
    async fn resend_email_channel_sends_dual_text_and_html_bodies_and_parses_id()
    -> Result<(), Box<dyn std::error::Error>> {
        let captured: Arc<Mutex<Option<CapturedResend>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);

        let app = axum::Router::new().route(
            "/emails",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let cap = Arc::clone(&cap_clone);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let idem = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if let Ok(mut guard) = cap.lock() {
                        *guard = Some(CapturedResend { auth, idem, body });
                    }
                    (StatusCode::OK, r#"{"id":"email_99"}"#)
                }
            }),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let endpoint = HttpBaseUrl::parse("https://api.resend.com/emails")?;
        let policy = OutboundUrlPolicy::default().allow_host("api.resend.com");
        let channel = HttpEmailChannel::resend(
            transport,
            endpoint,
            policy,
            "noreply@example.com",
            SecretString::from_str_value("re_test_123"),
        )?;
        assert!(!format!("{channel:?}").contains("re_test_123"));

        let msg = NotificationMessage::new(
            "mail-1",
            "alice@example.com",
            "Welcome",
            "Hello Alice",
            EpochMs::from_millis(1_700_000_000_000),
        )?
        .with_html_body("<p>Hello <b>Alice</b></p>")?
        .with_dedup_key("welcome:alice:1")?;

        let result = channel.send(&msg).await?;
        assert_eq!(result.provider_message_id(), Some("email_99"));

        let req = captured
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone()
            .ok_or("missing request")?;
        assert_eq!(req.auth.as_deref(), Some("Bearer re_test_123"));
        assert_eq!(req.idem.as_deref(), Some("welcome:alice:1"));
        assert_eq!(
            req.body
                .get("to")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str),
            Some("alice@example.com")
        );
        assert_eq!(
            req.body.get("text").and_then(Value::as_str),
            Some("Hello Alice")
        );
        assert_eq!(
            req.body.get("html").and_then(Value::as_str),
            Some("<p>Hello <b>Alice</b></p>")
        );
        Ok(())
    }

    #[tokio::test]
    async fn postmark_email_channel_sends_dual_bodies_and_handles_429_retry_after()
    -> Result<(), Box<dyn std::error::Error>> {
        let captured: Arc<Mutex<Option<CapturedPostmark>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);

        let app = axum::Router::new()
            .route(
                "/email",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let cap = Arc::clone(&cap_clone);
                    async move {
                        let token = headers
                            .get("x-postmark-server-token")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        if let Ok(mut guard) = cap.lock() {
                            *guard = Some(CapturedPostmark { token, body });
                        }
                        (StatusCode::OK, r#"{"MessageID":"pm_42"}"#)
                    }
                }),
            )
            .route(
                "/rate-limited",
                post(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(header::RETRY_AFTER, HeaderValue::from_static("120"))],
                        r#"{"ErrorCode":429}"#,
                    )
                }),
            )
            .route(
                "/rate-limited-date",
                post(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(
                            header::RETRY_AFTER,
                            HeaderValue::from_static("Tue, 14 Nov 2023 22:15:00 GMT"),
                        )],
                        r#"{"ErrorCode":429}"#,
                    )
                }),
            );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let policy = OutboundUrlPolicy::default().allow_host("api.postmarkapp.com");

        let channel = HttpEmailChannel::postmark(
            transport.clone(),
            HttpBaseUrl::parse("https://api.postmarkapp.com/email")?,
            policy.clone(),
            "noreply@example.com",
            SecretString::from_str_value("pm_secret_token"),
        )?;

        let dual = NotificationMessage::new(
            "mail-2",
            "bob@example.com",
            "Invoice",
            "Total: $10",
            EpochMs::from_millis(1_700_000_000_000),
        )?
        .with_html_body("<p>Total: <strong>$10</strong></p>")?;

        let result = channel.send(&dual).await?;
        assert_eq!(result.provider_message_id(), Some("pm_42"));

        let req = captured
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone()
            .ok_or("missing request")?;
        assert_eq!(req.token.as_deref(), Some("pm_secret_token"));
        assert_eq!(
            req.body.get("TextBody").and_then(Value::as_str),
            Some("Total: $10")
        );
        assert_eq!(
            req.body.get("HtmlBody").and_then(Value::as_str),
            Some("<p>Total: <strong>$10</strong></p>")
        );

        // Plain-text-only message omits HtmlBody.
        let plain = NotificationMessage::new(
            "mail-3",
            "bob@example.com",
            "Plain",
            "Just text",
            EpochMs::from_millis(1_700_000_000_000),
        )?;
        channel.send(&plain).await?;
        let plain_req = captured
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone()
            .ok_or("missing request")?;
        assert_eq!(
            plain_req.body.get("TextBody").and_then(Value::as_str),
            Some("Just text")
        );
        assert!(plain_req.body.get("HtmlBody").is_none());

        // HTTP 429 parses delta-seconds Retry-After header into NotificationError::RateLimited.
        let rl_channel = HttpEmailChannel::postmark(
            transport.clone(),
            HttpBaseUrl::parse("https://api.postmarkapp.com/rate-limited")?,
            policy.clone(),
            "noreply@example.com",
            SecretString::from_str_value("pm_secret_token"),
        )?;
        assert!(matches!(
            rl_channel.send(&plain).await,
            Err(NotificationError::RateLimited {
                retry_after_secs: Some(120),
                ..
            })
        ));

        // HTTP 429 parses HTTP-date Retry-After header relative to injected clock.
        let rl_date_channel = HttpEmailChannel::postmark(
            transport,
            HttpBaseUrl::parse("https://api.postmarkapp.com/rate-limited-date")?,
            policy,
            "noreply@example.com",
            SecretString::from_str_value("pm_secret_token"),
        )?
        .with_clock(EpochClock::fixed(EpochMs::from_secs(1_700_000_000)));
        assert!(matches!(
            rl_date_channel.send(&plain).await,
            Err(NotificationError::RateLimited {
                retry_after_secs: Some(100),
                ..
            })
        ));
        Ok(())
    }
}

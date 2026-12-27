//! Pluggable HTTP Email API channel provider (`Resend`, `Postmark`, or custom [`EmailApiCodec`]).

use std::sync::Arc;

use serde_json::json;
use svrkit_core::SecretString;
use svrkit_http_client::{HttpBaseUrl, HttpClient, RequestOptions};

use crate::OutboundUrlPolicy;
use crate::message::{
    ChannelKind, NotificationDeliveryResult, NotificationError, NotificationMessage,
};
use crate::port::NotificationChannel;
use crate::providers::map_transport_error;

/// Pluggable wire codec for HTTP Email API providers.
pub trait EmailApiCodec: Send + Sync {
    /// Stable provider identifier (for example `"email-resend"`).
    fn provider_name(&self) -> &str;

    /// Builds the provider-specific JSON request body from a [`NotificationMessage`].
    fn build_request_body(
        &self,
        from: &str,
        message: &NotificationMessage,
    ) -> Result<serde_json::Value, NotificationError>;

    /// Attaches provider-specific authentication and idempotency headers to `options`.
    fn apply_auth_headers(
        &self,
        api_key: &SecretString,
        message: &NotificationMessage,
        options: RequestOptions,
    ) -> RequestOptions;

    /// Extracts an optional provider message ID from the JSON response body.
    fn extract_message_id(&self, response_body: &str) -> Option<String> {
        let parsed: serde_json::Value = serde_json::from_str(response_body).ok()?;
        parsed
            .get("id")
            .or_else(|| parsed.get("MessageID"))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    }
}

/// Built-in [`EmailApiCodec`] for Resend (`POST /emails`, `Authorization: Bearer <key>`).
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
    ) -> Result<serde_json::Value, NotificationError> {
        Ok(json!({
            "from": from,
            "to": [message.recipient],
            "subject": message.subject,
            "text": message.body,
        }))
    }

    fn apply_auth_headers(
        &self,
        api_key: &SecretString,
        message: &NotificationMessage,
        mut options: RequestOptions,
    ) -> RequestOptions {
        options = options.with_bearer_token(api_key.clone());
        if let Some(ref key) = message.dedup_key {
            options = options.with_header("idempotency-key", key.clone());
        }
        options
    }
}

/// Built-in [`EmailApiCodec`] for Postmark (`POST /email`, `X-Postmark-Server-Token: <key>`).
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
    ) -> Result<serde_json::Value, NotificationError> {
        Ok(json!({
            "From": from,
            "To": message.recipient,
            "Subject": message.subject,
            "TextBody": message.body,
        }))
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
        let resp = self
            .transport
            .post_json_text(&self.endpoint, &body, &opts)
            .await
            .map_err(|err| map_transport_error(self.provider_name(), err))?;

        Ok(NotificationDeliveryResult::sent(
            self.codec.extract_message_id(&resp),
        ))
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use axum::Json;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use svrkit_core::EpochMs;
    use svrkit_http_client::HttpClientConfig;

    use super::*;

    #[tokio::test]
    async fn resend_email_channel_sends_bearer_token_and_parses_message_id() {
        let app = axum::Router::new().route(
            "/emails",
            post(
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                    assert_eq!(
                        headers.get("authorization").and_then(|v| v.to_str().ok()),
                        Some("Bearer re_test_123")
                    );
                    assert_eq!(body["to"][0], "alice@example.com");
                    (StatusCode::OK, r#"{"id":"email_99"}"#)
                },
            ),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let endpoint = HttpBaseUrl::parse("https://api.resend.com/emails").expect("url");
        let policy = OutboundUrlPolicy::default().allow_host("api.resend.com");
        let channel = HttpEmailChannel::new(
            transport,
            endpoint,
            policy,
            "noreply@example.com",
            SecretString::from_str_value("re_test_123"),
            Arc::new(ResendEmailCodec),
        )
        .expect("channel");

        let msg = NotificationMessage::new(
            "mail-1",
            "alice@example.com",
            "Welcome",
            "Hello Alice",
            EpochMs::from_millis(1_700_000_000_000),
        )
        .expect("msg");
        let result = channel.send(&msg).await.expect("send");
        assert_eq!(result.provider_message_id.as_deref(), Some("email_99"));
    }
}

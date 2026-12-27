//! Generic HMAC-SHA256 (`t=...,v1=...`) signed JSON webhook channel provider with 100%-private
//! configuration fields and HTTP `429 Retry-After` parsing.

use core::fmt;

use serde::Serialize;
use svrkit_core::{Clock as _, SecretString};
use svrkit_http::OutboundUrlPolicy;
use svrkit_http::webhook::sign_hmac_webhook_payload;
use svrkit_http_client::{HttpBaseUrl, HttpClient, Method, RequestOptions};
use svrkit_notify::{
    ChannelKind, NotificationChannel, NotificationDeliveryResult, NotificationError,
    NotificationMessage,
};
use svrkit_runtime::EpochClock;

use crate::error::{check_raw_response, map_transport_error};

/// Encapsulated configuration for [`WebhookChannel`] with 100%-private fields and redacted `Debug`.
#[derive(Clone)]
pub struct WebhookChannelConfig {
    provider_name: String,
    endpoint: HttpBaseUrl,
    policy: OutboundUrlPolicy,
    signing_secret: Option<SecretString>,
    clock: EpochClock,
    static_headers: Vec<(String, String)>,
}

impl fmt::Debug for WebhookChannelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self
            .static_headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        f.debug_struct("WebhookChannelConfig")
            .field("provider_name", &self.provider_name)
            .field("endpoint_host", &self.endpoint.host())
            .field("has_signing_secret", &self.signing_secret.is_some())
            .field("static_header_names", &header_names)
            .finish()
    }
}

impl WebhookChannelConfig {
    /// Creates a webhook channel configuration targeting `endpoint` guarded by `policy`.
    pub fn new(
        endpoint: HttpBaseUrl,
        policy: OutboundUrlPolicy,
    ) -> Result<Self, NotificationError> {
        policy
            .check_url(endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;
        Ok(Self {
            provider_name: "webhook".to_owned(),
            endpoint,
            policy,
            signing_secret: None,
            clock: EpochClock::system(),
            static_headers: Vec::new(),
        })
    }

    #[must_use]
    pub fn with_provider_name(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if !name.trim().is_empty() {
            self.provider_name = name;
        }
        self
    }

    #[must_use]
    pub fn with_signing_secret(mut self, secret: SecretString) -> Self {
        self.signing_secret = Some(secret);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.static_headers.push((name.into(), value.into()));
        self
    }

    /// Returns the configured provider name.
    #[must_use]
    pub fn provider_name(&self) -> &str {
        &self.provider_name
    }

    /// Returns the validated target endpoint URL.
    #[must_use]
    pub const fn endpoint(&self) -> &HttpBaseUrl {
        &self.endpoint
    }

    /// Returns the active [`OutboundUrlPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &OutboundUrlPolicy {
        &self.policy
    }

    /// Returns `true` when HMAC-SHA256 payload signing is configured.
    #[must_use]
    pub const fn has_signing_secret(&self) -> bool {
        self.signing_secret.is_some()
    }

    /// Returns the configured static headers attached to outbound requests.
    #[must_use]
    pub fn static_headers(&self) -> &[(String, String)] {
        &self.static_headers
    }
}

/// Outbound JSON webhook notification channel supporting constant-time HMAC-SHA256 signing
/// (`X-Webhook-Timestamp` + `X-Webhook-Signature`), `Idempotency-Key` forwarding, and HTTP `429`
/// `Retry-After` parsing.
#[derive(Debug, Clone)]
pub struct WebhookChannel {
    transport: HttpClient,
    config: WebhookChannelConfig,
}

#[derive(Serialize)]
struct WebhookEnvelope<'a> {
    id: &'a str,
    dedup_key: Option<&'a str>,
    recipient: &'a str,
    subject: &'a str,
    body: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    html_body: Option<&'a str>,
    severity: &'static str,
    metadata: &'a std::collections::BTreeMap<String, String>,
    created_at_ms: i64,
}

impl WebhookChannel {
    #[must_use]
    pub const fn new(transport: HttpClient, config: WebhookChannelConfig) -> Self {
        Self { transport, config }
    }

    /// Returns the channel configuration.
    #[must_use]
    pub const fn config(&self) -> &WebhookChannelConfig {
        &self.config
    }
}

impl NotificationChannel for WebhookChannel {
    fn kind(&self) -> ChannelKind {
        ChannelKind::Webhook
    }

    fn provider_name(&self) -> &str {
        &self.config.provider_name
    }

    async fn send(
        &self,
        message: &NotificationMessage,
    ) -> Result<NotificationDeliveryResult, NotificationError> {
        self.config
            .policy
            .check_url(self.config.endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;

        let envelope = WebhookEnvelope {
            id: message.id(),
            dedup_key: message.dedup_key(),
            recipient: message.recipient(),
            subject: message.subject(),
            body: message.text_body(),
            html_body: message.html_body(),
            severity: message.severity().as_str(),
            metadata: message.metadata(),
            created_at_ms: message.created_at().as_millis(),
        };

        let payload_bytes = serde_json::to_vec(&envelope)
            .map_err(|err| NotificationError::Permanent(err.to_string()))?;

        let mut opts = RequestOptions::new();
        for (k, v) in &self.config.static_headers {
            opts = opts.with_header(k.clone(), v.clone());
        }
        if let Some(key) = message.dedup_key() {
            opts = opts.with_header("idempotency-key", key);
        }
        let now_secs = self.config.clock.now_secs();
        if let Some(ref secret) = self.config.signing_secret {
            let sig = sign_hmac_webhook_payload(secret, now_secs, &payload_bytes);
            opts = opts
                .with_header("x-webhook-timestamp", now_secs.as_secs().to_string())
                .with_header("x-webhook-signature", sig);
        }

        let resp = self
            .transport
            .send_raw(
                Method::POST,
                &self.config.endpoint,
                Some(payload_bytes.into()),
                &opts,
            )
            .await
            .map_err(|err| map_transport_error(&self.config.provider_name, err))?;

        check_raw_response(&self.config.provider_name, &resp, now_secs)?;

        Ok(NotificationDeliveryResult::sent(None))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::routing::post;
    use svrkit_core::{EpochMs, EpochSecs};
    use svrkit_http::webhook::{
        DEFAULT_WEBHOOK_SIGNATURE_HEADER, ReplayWindow, verify_hmac_webhook_header,
    };
    use svrkit_http_client::HttpClientConfig;

    use super::*;

    #[tokio::test]
    async fn webhook_channel_signs_exact_payload_and_forwards_idempotency_key()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Clone)]
        struct CapturedWebhook {
            sig: String,
            idem: String,
            body: Vec<u8>,
        }

        let captured: Arc<Mutex<Option<CapturedWebhook>>> = Arc::new(Mutex::new(None));
        let captured_clone = Arc::clone(&captured);

        let app = axum::Router::new().route(
            "/hook",
            post(move |headers: HeaderMap, body: axum::body::Bytes| {
                let cap = Arc::clone(&captured_clone);
                async move {
                    let sig = headers
                        .get("x-webhook-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let idem = headers
                        .get("idempotency-key")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    if let Ok(mut guard) = cap.lock() {
                        *guard = Some(CapturedWebhook {
                            sig,
                            idem,
                            body: body.to_vec(),
                        });
                    }
                    (StatusCode::OK, "ok")
                }
            }),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let secret = SecretString::from_str_value("whsec_demo_secret");
        let url = HttpBaseUrl::parse("https://hooks.example.com/hook")?;
        let policy = OutboundUrlPolicy::default().allow_host("hooks.example.com");
        let cfg = WebhookChannelConfig::new(url, policy)?
            .with_provider_name("tenant-webhook")
            .with_signing_secret(secret.clone())
            .with_clock(EpochClock::fixed(EpochMs::from_secs(1_700_000_000)));
        assert_eq!(cfg.provider_name(), "tenant-webhook");
        assert!(cfg.has_signing_secret());
        assert!(!format!("{cfg:?}").contains("whsec_demo_secret"));

        let channel = WebhookChannel::new(transport, cfg);
        let msg = NotificationMessage::new(
            "notif-1",
            "ops-team",
            "Approval Pending",
            "Order #42 awaits review",
            EpochMs::from_millis(1_700_000_000_000),
        )?
        .with_html_body("<p>Order #42 awaits review</p>")?
        .with_dedup_key("order:42:pending")?;

        channel.send(&msg).await?;

        let req = captured
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone()
            .ok_or("missing captured webhook")?;
        assert_eq!(req.idem, "order:42:pending");
        assert!(
            verify_hmac_webhook_header(
                core::slice::from_ref(&secret),
                DEFAULT_WEBHOOK_SIGNATURE_HEADER,
                &req.sig,
                &req.body,
                EpochSecs::from_secs(1_700_000_010).to_ms(),
                ReplayWindow::from_secs(300),
            )
            .is_ok()
        );

        let parsed: serde_json::Value = serde_json::from_slice(&req.body)?;
        assert_eq!(
            parsed.get("body").and_then(serde_json::Value::as_str),
            Some("Order #42 awaits review")
        );
        assert_eq!(
            parsed.get("html_body").and_then(serde_json::Value::as_str),
            Some("<p>Order #42 awaits review</p>")
        );
        Ok(())
    }

    #[tokio::test]
    async fn webhook_channel_parses_429_retry_after_header()
    -> Result<(), Box<dyn std::error::Error>> {
        let app = axum::Router::new().route(
            "/rl",
            post(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, HeaderValue::from_static("90"))],
                    "rate limited",
                )
            }),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let url = HttpBaseUrl::parse("https://hooks.example.com/rl")?;
        let policy = OutboundUrlPolicy::default().allow_host("hooks.example.com");
        let cfg = WebhookChannelConfig::new(url, policy)?;
        let channel = WebhookChannel::new(transport, cfg);

        let msg = NotificationMessage::new(
            "notif-2",
            "ops",
            "Ping",
            "Hello",
            EpochMs::from_millis(1_700_000_000_000),
        )?;
        assert!(matches!(
            channel.send(&msg).await,
            Err(NotificationError::RateLimited {
                retry_after_secs: Some(90),
                ..
            })
        ));
        Ok(())
    }
}

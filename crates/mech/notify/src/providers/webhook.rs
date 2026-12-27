//! Generic HMAC-SHA256 signed JSON webhook channel provider.

use serde::Serialize;
use svrkit_core::{Clock as _, SecretString};
use svrkit_http::webhook::sign_hmac_webhook_payload;
use svrkit_http_client::{HttpBaseUrl, HttpClient, RequestOptions};
use svrkit_runtime::EpochClock;

use crate::OutboundUrlPolicy;
use crate::message::{
    ChannelKind, NotificationDeliveryResult, NotificationError, NotificationMessage,
};
use crate::port::NotificationChannel;
use crate::providers::map_transport_error;

/// Configuration for [`WebhookChannel`].
#[derive(Clone)]
pub struct WebhookChannelConfig {
    pub provider_name: String,
    pub endpoint: HttpBaseUrl,
    pub policy: OutboundUrlPolicy,
    pub signing_secret: Option<SecretString>,
    pub clock: EpochClock,
    pub static_headers: Vec<(String, String)>,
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
        self.provider_name = name.into();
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
}

/// Outbound JSON webhook notification channel supporting constant-time HMAC-SHA256 signing
/// (`X-Webhook-Timestamp` + `X-Webhook-Signature`) and `Idempotency-Key` forwarding.
#[derive(Clone)]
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
    severity: &'static str,
    metadata: &'a std::collections::BTreeMap<String, String>,
    created_at_ms: i64,
}

impl WebhookChannel {
    #[must_use]
    pub const fn new(transport: HttpClient, config: WebhookChannelConfig) -> Self {
        Self { transport, config }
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
            id: &message.id,
            dedup_key: message.dedup_key.as_deref(),
            recipient: &message.recipient,
            subject: &message.subject,
            body: &message.body,
            severity: message.severity.as_str(),
            metadata: &message.metadata,
            created_at_ms: message.created_at.as_millis(),
        };

        let payload_bytes = serde_json::to_vec(&envelope)
            .map_err(|err| NotificationError::Permanent(err.to_string()))?;

        let mut opts = RequestOptions::new();
        for (k, v) in &self.config.static_headers {
            opts = opts.with_header(k.clone(), v.clone());
        }
        if let Some(ref key) = message.dedup_key {
            opts = opts.with_header("idempotency-key", key.clone());
        }
        if let Some(ref secret) = self.config.signing_secret {
            let now_secs = self.config.clock.now_secs();
            let sig = sign_hmac_webhook_payload(secret, now_secs, &payload_bytes);
            opts = opts
                .with_header("x-webhook-timestamp", now_secs.as_secs().to_string())
                .with_header("x-webhook-signature", sig);
        }

        let resp = self
            .transport
            .send_raw(
                svrkit_http_client::Method::POST,
                &self.config.endpoint,
                Some(payload_bytes.into()),
                &opts,
            )
            .await
            .map_err(|err| map_transport_error(&self.config.provider_name, err))?;
        if !(200..300).contains(&resp.status()) {
            return Err(map_transport_error(
                &self.config.provider_name,
                svrkit_http_client::TransportError::HttpStatus {
                    status: resp.status(),
                },
            ));
        }

        Ok(NotificationDeliveryResult::sent(None))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use svrkit_core::{EpochMs, EpochSecs};
    use svrkit_http_client::HttpClientConfig;

    use super::*;
    use svrkit_http::webhook::{
        DEFAULT_WEBHOOK_SIGNATURE_HEADER, ReplayWindow, verify_hmac_webhook_header,
    };

    #[tokio::test]
    async fn webhook_channel_signs_exact_payload_and_forwards_idempotency_key() {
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
                    *cap.lock().expect("lock") = Some(CapturedWebhook {
                        sig,
                        idem,
                        body: body.to_vec(),
                    });
                    (StatusCode::OK, "ok")
                }
            }),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let secret = SecretString::from_str_value("whsec_demo_secret");
        let url = HttpBaseUrl::parse("https://hooks.example.com/hook").expect("url");
        let policy = OutboundUrlPolicy::default().allow_host("hooks.example.com");
        let cfg = WebhookChannelConfig::new(url, policy)
            .expect("cfg")
            .with_signing_secret(secret.clone())
            .with_clock(EpochClock::fixed(EpochMs::from_secs(1_700_000_000)));

        let channel = WebhookChannel::new(transport, cfg);
        let msg = NotificationMessage::new(
            "notif-1",
            "ops-team",
            "Approval Pending",
            "Order #42 awaits review",
            EpochMs::from_millis(1_700_000_000_000),
        )
        .expect("msg")
        .with_dedup_key("order:42:pending")
        .expect("dedup");

        channel.send(&msg).await.expect("send");

        let req = captured
            .lock()
            .expect("lock")
            .clone()
            .expect("captured webhook");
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
    }
}

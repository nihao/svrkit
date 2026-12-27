//! IM bot webhook channel provider supporting Slack, Feishu/Lark, WeCom, and DingTalk formats.

use serde_json::json;
use svrkit_core::SecretString;
use svrkit_http_client::{HttpBaseUrl, JsonTransport, RequestOptions};
use svrkit_runtime::EpochClock;

use crate::OutboundUrlPolicy;
use crate::message::{
    ChannelKind, NotificationDeliveryResult, NotificationError, NotificationMessage,
};
use crate::port::NotificationChannel;
use crate::providers::map_transport_error;
use crate::signing::{sign_dingtalk_timestamp, sign_feishu_timestamp};

/// Wire format selector for [`ImWebhookChannel`].
#[derive(Clone)]
pub enum ImWebhookFormat {
    /// Slack incoming webhook (`{"text": "..."}`).
    Slack,
    /// Feishu/Lark custom bot (`{"msg_type": "text", "content": {"text": "..."}, ...}`).
    Feishu {
        signing_secret: Option<SecretString>,
    },
    /// WeCom (Enterprise WeChat) group robot (`{"msgtype": "markdown", "markdown": {"content": "..."}}`).
    WeCom,
    /// DingTalk custom robot (`{"msgtype": "markdown", "markdown": {"title": "...", "text": "..."}}`)
    /// with optional HMAC-SHA256 query parameters (`timestamp`, `sign`).
    DingTalk {
        signing_secret: Option<SecretString>,
    },
}

impl ImWebhookFormat {
    #[must_use]
    pub const fn provider_name(&self) -> &'static str {
        match self {
            Self::Slack => "im-slack",
            Self::Feishu { .. } => "im-feishu",
            Self::WeCom => "im-wecom",
            Self::DingTalk { .. } => "im-dingtalk",
        }
    }
}

/// Outbound IM bot webhook channel backed by [`JsonTransport`] and [`OutboundUrlPolicy`].
#[derive(Clone)]
pub struct ImWebhookChannel {
    transport: JsonTransport,
    endpoint: HttpBaseUrl,
    policy: OutboundUrlPolicy,
    format: ImWebhookFormat,
    clock: EpochClock,
}

impl ImWebhookChannel {
    /// Constructs a policy-checked IM webhook channel.
    pub fn new(
        transport: JsonTransport,
        endpoint: HttpBaseUrl,
        policy: OutboundUrlPolicy,
        format: ImWebhookFormat,
    ) -> Result<Self, NotificationError> {
        policy
            .check_url(endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;
        Ok(Self {
            transport,
            endpoint,
            policy,
            format,
            clock: EpochClock::system(),
        })
    }

    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }
}

fn severity_upper(severity: crate::message::NotificationSeverity) -> &'static str {
    match severity {
        crate::message::NotificationSeverity::Info => "INFO",
        crate::message::NotificationSeverity::Warning => "WARNING",
        crate::message::NotificationSeverity::Critical => "CRITICAL",
    }
}

fn format_heading_and_body(message: &NotificationMessage) -> String {
    if message.subject.is_empty() {
        message.body.clone()
    } else {
        format!(
            "[{}] {}\n{}",
            severity_upper(message.severity),
            message.subject,
            message.body
        )
    }
}

impl NotificationChannel for ImWebhookChannel {
    fn kind(&self) -> ChannelKind {
        ChannelKind::Im
    }

    fn provider_name(&self) -> &str {
        self.format.provider_name()
    }

    async fn send(
        &self,
        message: &NotificationMessage,
    ) -> Result<NotificationDeliveryResult, NotificationError> {
        self.policy
            .check_url(self.endpoint.as_str())
            .map_err(|err| NotificationError::PolicyDenied(err.to_string()))?;

        let text = format_heading_and_body(message);
        let mut opts = RequestOptions::new();

        let payload = match &self.format {
            ImWebhookFormat::Slack => json!({ "text": text }),
            ImWebhookFormat::WeCom => json!({
                "msgtype": "markdown",
                "markdown": { "content": text }
            }),
            ImWebhookFormat::Feishu { signing_secret } => {
                let mut obj = json!({
                    "msg_type": "text",
                    "content": { "text": text }
                });
                if let Some(secret) = signing_secret {
                    let ts = self.clock.now().to_secs().as_secs();
                    let sign = sign_feishu_timestamp(secret, ts);
                    if let Some(map) = obj.as_object_mut() {
                        map.insert("timestamp".to_owned(), json!(ts.to_string()));
                        map.insert("sign".to_owned(), json!(sign));
                    }
                }
                obj
            }
            ImWebhookFormat::DingTalk { signing_secret } => {
                if let Some(secret) = signing_secret {
                    let ts_ms = self.clock.now().as_millis();
                    let sign = sign_dingtalk_timestamp(secret, ts_ms);
                    opts = opts
                        .with_query_param("timestamp", ts_ms.to_string())
                        .with_query_param("sign", sign);
                }
                let title = if message.subject.is_empty() {
                    "Notification"
                } else {
                    message.subject.as_str()
                };
                json!({
                    "msgtype": "markdown",
                    "markdown": {
                        "title": title,
                        "text": text,
                    }
                })
            }
        };

        let _ = self
            .transport
            .post_json_text(&self.endpoint, &payload, &opts)
            .await
            .map_err(|err| map_transport_error(self.provider_name(), err))?;

        Ok(NotificationDeliveryResult::sent(None))
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::StatusCode;
    use axum::routing::post;
    use svrkit_core::EpochMs;
    use svrkit_http_client::TransportConfig;

    use super::*;

    #[tokio::test]
    async fn feishu_channel_attaches_timestamp_and_sign_fields() {
        let captured: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);
        let app = axum::Router::new().route(
            "/bot",
            post(move |Json(body): Json<serde_json::Value>| {
                let cap = Arc::clone(&cap_clone);
                async move {
                    *cap.lock().expect("lock") = Some(body);
                    (StatusCode::OK, r#"{"code":0}"#)
                }
            }),
        );

        let transport = JsonTransport::from_router(TransportConfig::default(), app);
        let endpoint = HttpBaseUrl::parse("https://open.feishu.cn/bot").expect("url");
        let policy = OutboundUrlPolicy::default().allow_host("open.feishu.cn");
        let channel = ImWebhookChannel::new(
            transport,
            endpoint,
            policy,
            ImWebhookFormat::Feishu {
                signing_secret: Some(SecretString::from_str_value("feishu-sec")),
            },
        )
        .expect("channel")
        .with_clock(EpochClock::fixed_secs(1_700_000_000));

        let msg = NotificationMessage::new(
            "im-1",
            "oncall",
            "Disk Alert",
            "Usage > 90%",
            EpochMs::from_millis(1_700_000_000_000),
        )
        .expect("msg");
        channel.send(&msg).await.expect("send");

        let body = captured.lock().expect("lock").clone().expect("body");
        assert_eq!(body["msg_type"], "text");
        assert_eq!(body["timestamp"], "1700000000");
        assert!(body["sign"].as_str().is_some_and(|s| s.len() == 44));
    }
}

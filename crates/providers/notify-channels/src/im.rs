//! IM bot webhook channel provider supporting Slack, Feishu/Lark, WeCom, and DingTalk formats
//! with HTTP-200 business error code validation and HTTP `429 Retry-After` parsing.

use core::fmt;

use serde_json::{Value, json};
use svrkit_core::{Clock as _, SecretString, is_valid_visible_token as is_valid_token};
use svrkit_http::OutboundUrlPolicy;
use svrkit_http_client::{HttpBaseUrl, HttpClient, RequestOptions};
use svrkit_notify::{
    ChannelKind, NotificationChannel, NotificationDeliveryResult, NotificationError,
    NotificationMessage, NotificationSeverity,
};
use svrkit_runtime::EpochClock;

use crate::error::post_json_raw_text;
use crate::signing::{sign_dingtalk_timestamp, sign_feishu_timestamp};

/// Wire format selector for [`ImWebhookChannel`].
#[derive(Debug, Clone)]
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

/// Outbound IM bot webhook channel backed by [`HttpClient`] and [`OutboundUrlPolicy`].
#[derive(Clone)]
pub struct ImWebhookChannel {
    transport: HttpClient,
    endpoint: HttpBaseUrl,
    policy: OutboundUrlPolicy,
    format: ImWebhookFormat,
    clock: EpochClock,
}

impl fmt::Debug for ImWebhookChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImWebhookChannel")
            .field("provider_name", &self.format.provider_name())
            .field("endpoint_host", &self.endpoint.host())
            .field("format", &self.format)
            .finish()
    }
}

impl ImWebhookChannel {
    /// Constructs a policy-checked IM webhook channel.
    pub fn new(
        transport: HttpClient,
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

    /// Returns the configured IM webhook endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &HttpBaseUrl {
        &self.endpoint
    }

    /// Returns the active [`OutboundUrlPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &OutboundUrlPolicy {
        &self.policy
    }

    /// Returns the configured [`ImWebhookFormat`].
    #[must_use]
    pub const fn format(&self) -> &ImWebhookFormat {
        &self.format
    }
}

fn severity_upper(severity: NotificationSeverity) -> &'static str {
    match severity {
        NotificationSeverity::Info => "INFO",
        NotificationSeverity::Warning => "WARNING",
        NotificationSeverity::Critical => "CRITICAL",
    }
}

fn format_heading_and_body(message: &NotificationMessage) -> String {
    if message.subject().is_empty() {
        message.text_body().to_owned()
    } else {
        format!(
            "[{}] {}\n{}",
            severity_upper(message.severity()),
            message.subject(),
            message.text_body()
        )
    }
}

fn classify_feishu_response(body: &str) -> Result<(), NotificationError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
        NotificationError::Transient("im-feishu returned non-JSON HTTP 200 body".to_owned())
    })?;
    let code = parsed
        .get("code")
        .or_else(|| parsed.get("StatusCode"))
        .and_then(Value::as_i64);
    let Some(code) = code else {
        return Err(NotificationError::Transient(
            "im-feishu HTTP 200 response missing code/StatusCode".to_owned(),
        ));
    };
    if code == 0 {
        return Ok(());
    }
    match code {
        9499 | 11232 | 99_991_400 => Err(NotificationError::RateLimited {
            retry_after_secs: None,
            message: format!("im-feishu rate limited (code={code})"),
        }),
        19021 | 19022 | 19024 | 99_991_663 => Err(NotificationError::AuthFailed(format!(
            "im-feishu authentication or signature rejected (code={code})"
        ))),
        19002 | 99_991_403 => Err(NotificationError::Transient(format!(
            "im-feishu transient upstream error (code={code})"
        ))),
        _ if code >= 500_000 => Err(NotificationError::Transient(format!(
            "im-feishu transient upstream error (code={code})"
        ))),
        _ => Err(NotificationError::Permanent(format!(
            "im-feishu rejected request (code={code})"
        ))),
    }
}

fn classify_dingtalk_response(body: &str) -> Result<(), NotificationError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
        NotificationError::Transient("im-dingtalk returned non-JSON HTTP 200 body".to_owned())
    })?;
    let Some(errcode) = parsed.get("errcode").and_then(Value::as_i64) else {
        return Err(NotificationError::Transient(
            "im-dingtalk HTTP 200 response missing errcode".to_owned(),
        ));
    };
    if errcode == 0 {
        return Ok(());
    }
    match errcode {
        88 | 130_101 | 400_008 => Err(NotificationError::RateLimited {
            retry_after_secs: None,
            message: format!("im-dingtalk rate limited (errcode={errcode})"),
        }),
        300_001 | 310_000 => Err(NotificationError::AuthFailed(format!(
            "im-dingtalk authentication or signature rejected (errcode={errcode})"
        ))),
        -1 | 500..=599 => Err(NotificationError::Transient(format!(
            "im-dingtalk transient upstream error (errcode={errcode})"
        ))),
        _ => Err(NotificationError::Permanent(format!(
            "im-dingtalk rejected request (errcode={errcode})"
        ))),
    }
}

fn classify_wecom_response(body: &str) -> Result<(), NotificationError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let parsed: Value = serde_json::from_str(trimmed).map_err(|_| {
        NotificationError::Transient("im-wecom returned non-JSON HTTP 200 body".to_owned())
    })?;
    let Some(errcode) = parsed.get("errcode").and_then(Value::as_i64) else {
        return Err(NotificationError::Transient(
            "im-wecom HTTP 200 response missing errcode".to_owned(),
        ));
    };
    if errcode == 0 {
        return Ok(());
    }
    match errcode {
        45009 | 45033 => Err(NotificationError::RateLimited {
            retry_after_secs: None,
            message: format!("im-wecom rate limited (errcode={errcode})"),
        }),
        40001 | 40014 | 42001 | 93000 => Err(NotificationError::AuthFailed(format!(
            "im-wecom authentication or webhook key rejected (errcode={errcode})"
        ))),
        -1 => Err(NotificationError::Transient(format!(
            "im-wecom transient upstream error (errcode={errcode})"
        ))),
        _ => Err(NotificationError::Permanent(format!(
            "im-wecom rejected request (errcode={errcode})"
        ))),
    }
}

fn classify_slack_error_code(code: &str) -> NotificationError {
    let safe_code = if !code.is_empty() && code.len() <= 64 && is_valid_token(code) {
        code
    } else {
        "unknown_error"
    };
    match safe_code {
        "ratelimited" | "rate_limited" => NotificationError::RateLimited {
            retry_after_secs: None,
            message: format!("im-slack rate limited ({safe_code})"),
        },
        "invalid_token" | "not_authed" | "account_inactive" | "token_revoked" | "invalid_auth" => {
            NotificationError::AuthFailed(format!("im-slack authentication failed ({safe_code})"))
        }
        "internal_error" | "service_unavailable" | "fatal_error" => {
            NotificationError::Transient(format!("im-slack transient failure ({safe_code})"))
        }
        _ => NotificationError::Permanent(format!("im-slack rejected request ({safe_code})")),
    }
}

fn classify_slack_response(body: &str) -> Result<(), NotificationError> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("ok") {
        return Ok(());
    }
    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && let Some(ok) = parsed.get("ok").and_then(Value::as_bool)
    {
        if ok {
            return Ok(());
        }
        let code = parsed
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown_error");
        return Err(classify_slack_error_code(code));
    }
    Err(classify_slack_error_code(trimmed))
}

fn validate_im_http_200_body(
    format: &ImWebhookFormat,
    body: &str,
) -> Result<(), NotificationError> {
    match format {
        ImWebhookFormat::Feishu { .. } => classify_feishu_response(body),
        ImWebhookFormat::DingTalk { .. } => classify_dingtalk_response(body),
        ImWebhookFormat::WeCom => classify_wecom_response(body),
        ImWebhookFormat::Slack => classify_slack_response(body),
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
                    let ts = self.clock.now_secs().as_secs();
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
                    let ts_ms = self.clock.now_ms().as_millis();
                    let sign = sign_dingtalk_timestamp(secret, ts_ms);
                    opts = opts
                        .with_query_param("timestamp", ts_ms.to_string())
                        .with_query_param("sign", sign);
                }
                let title = if message.subject().is_empty() {
                    "Notification"
                } else {
                    message.subject()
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

        let response_body = post_json_raw_text(
            &self.transport,
            self.provider_name(),
            &self.endpoint,
            &payload,
            &opts,
            self.clock.now_secs(),
        )
        .await?;

        validate_im_http_200_body(&self.format, &response_body)?;

        Ok(NotificationDeliveryResult::sent(None))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::Json;
    use axum::http::{HeaderValue, StatusCode, header};
    use axum::routing::post;
    use svrkit_core::EpochMs;
    use svrkit_http_client::HttpClientConfig;

    use super::*;

    fn test_message() -> Result<NotificationMessage, NotificationError> {
        NotificationMessage::new(
            "im-1",
            "oncall",
            "Disk Alert",
            "Usage > 90%",
            EpochMs::from_millis(1_700_000_000_000),
        )
    }

    #[tokio::test]
    async fn feishu_channel_attaches_timestamp_and_sign_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let captured: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);
        let app = axum::Router::new().route(
            "/bot",
            post(move |Json(body): Json<Value>| {
                let cap = Arc::clone(&cap_clone);
                async move {
                    if let Ok(mut guard) = cap.lock() {
                        *guard = Some(body);
                    }
                    (StatusCode::OK, r#"{"code":0}"#)
                }
            }),
        );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let endpoint = HttpBaseUrl::parse("https://open.feishu.cn/bot")?;
        let policy = OutboundUrlPolicy::default().allow_host("open.feishu.cn");
        let channel = ImWebhookChannel::new(
            transport,
            endpoint,
            policy,
            ImWebhookFormat::Feishu {
                signing_secret: Some(SecretString::from_str_value("feishu-sec")),
            },
        )?
        .with_clock(EpochClock::fixed(EpochMs::from_secs(1_700_000_000)));

        let msg = test_message()?;
        channel.send(&msg).await?;

        let body = captured
            .lock()
            .map_err(|_| "lock poisoned")?
            .clone()
            .ok_or("missing captured body")?;
        assert_eq!(body.get("msg_type").and_then(Value::as_str), Some("text"));
        assert_eq!(
            body.get("timestamp").and_then(Value::as_str),
            Some("1700000000")
        );
        assert!(
            body.get("sign")
                .and_then(Value::as_str)
                .is_some_and(|s| s.len() == 44)
        );
        assert!(!format!("{channel:?}").contains("feishu-sec"));
        Ok(())
    }

    #[tokio::test]
    async fn im_channels_detect_http_200_application_error_codes_without_leaking_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let msg = test_message()?;

        // 1. Feishu HTTP 200 with non-zero code (19021 auth failure & 11232 rate limit)
        let feishu_app = axum::Router::new()
            .route(
                "/auth-fail",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"code":19021,"msg":"sign match fail secret=topsecret"}"#,
                    )
                }),
            )
            .route(
                "/rate-limit",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"StatusCode":11232,"StatusMessage":"too fast"}"#,
                    )
                }),
            );
        let feishu_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), feishu_app);
        let feishu_policy = OutboundUrlPolicy::default().allow_host("open.feishu.cn");

        let feishu_auth = ImWebhookChannel::new(
            feishu_transport.clone(),
            HttpBaseUrl::parse("https://open.feishu.cn/auth-fail")?,
            feishu_policy.clone(),
            ImWebhookFormat::Feishu {
                signing_secret: None,
            },
        )?;
        let err = feishu_auth.send(&msg).await.err();
        assert!(matches!(err, Some(NotificationError::AuthFailed(_))));
        assert!(!format!("{err:?}").contains("topsecret"));

        let feishu_rl = ImWebhookChannel::new(
            feishu_transport,
            HttpBaseUrl::parse("https://open.feishu.cn/rate-limit")?,
            feishu_policy,
            ImWebhookFormat::Feishu {
                signing_secret: None,
            },
        )?;
        assert!(matches!(
            feishu_rl.send(&msg).await,
            Err(NotificationError::RateLimited { .. })
        ));

        // 2. DingTalk HTTP 200 with non-zero errcode (310000 auth, 130101 rate limit)
        let dt_app = axum::Router::new()
            .route(
                "/auth",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"errcode":310000,"errmsg":"sign not match access_token=dt_secret"}"#,
                    )
                }),
            )
            .route(
                "/rl",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"errcode":130101,"errmsg":"send too fast"}"#,
                    )
                }),
            );
        let dt_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), dt_app);
        let dt_policy = OutboundUrlPolicy::default().allow_host("oapi.dingtalk.com");

        let dt_auth = ImWebhookChannel::new(
            dt_transport.clone(),
            HttpBaseUrl::parse("https://oapi.dingtalk.com/auth")?,
            dt_policy.clone(),
            ImWebhookFormat::DingTalk {
                signing_secret: None,
            },
        )?;
        let err = dt_auth.send(&msg).await.err();
        assert!(matches!(err, Some(NotificationError::AuthFailed(_))));
        assert!(!format!("{err:?}").contains("dt_secret"));

        let dt_rl = ImWebhookChannel::new(
            dt_transport,
            HttpBaseUrl::parse("https://oapi.dingtalk.com/rl")?,
            dt_policy,
            ImWebhookFormat::DingTalk {
                signing_secret: None,
            },
        )?;
        assert!(matches!(
            dt_rl.send(&msg).await,
            Err(NotificationError::RateLimited { .. })
        ));

        // 3. WeCom HTTP 200 with non-zero errcode (93000 auth, 40058 permanent)
        let wecom_app = axum::Router::new()
            .route(
                "/bad-key",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"errcode":93000,"errmsg":"invalid webhook key=wecom_secret"}"#,
                    )
                }),
            )
            .route(
                "/perm",
                post(|| async {
                    (
                        StatusCode::OK,
                        r#"{"errcode":40058,"errmsg":"content too long"}"#,
                    )
                }),
            );
        let wecom_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), wecom_app);
        let wecom_policy = OutboundUrlPolicy::default().allow_host("qyapi.weixin.qq.com");

        let wecom_auth = ImWebhookChannel::new(
            wecom_transport.clone(),
            HttpBaseUrl::parse("https://qyapi.weixin.qq.com/bad-key")?,
            wecom_policy.clone(),
            ImWebhookFormat::WeCom,
        )?;
        let err = wecom_auth.send(&msg).await.err();
        assert!(matches!(err, Some(NotificationError::AuthFailed(_))));
        assert!(!format!("{err:?}").contains("wecom_secret"));

        let wecom_perm = ImWebhookChannel::new(
            wecom_transport,
            HttpBaseUrl::parse("https://qyapi.weixin.qq.com/perm")?,
            wecom_policy,
            ImWebhookFormat::WeCom,
        )?;
        assert!(matches!(
            wecom_perm.send(&msg).await,
            Err(NotificationError::Permanent(_))
        ));

        // 4. Slack HTTP 200 with {"ok": false, "error": "ratelimited"} and plain "ok"
        let slack_app = axum::Router::new()
            .route("/ok", post(|| async { (StatusCode::OK, "ok") }))
            .route(
                "/fail",
                post(|| async { (StatusCode::OK, r#"{"ok":false,"error":"ratelimited"}"#) }),
            );
        let slack_transport =
            svrkit_testing::http_client_from_router(HttpClientConfig::default(), slack_app);
        let slack_policy = OutboundUrlPolicy::default().allow_host("hooks.slack.com");

        let slack_ok = ImWebhookChannel::new(
            slack_transport.clone(),
            HttpBaseUrl::parse("https://hooks.slack.com/ok")?,
            slack_policy.clone(),
            ImWebhookFormat::Slack,
        )?;
        slack_ok.send(&msg).await?;

        let slack_fail = ImWebhookChannel::new(
            slack_transport,
            HttpBaseUrl::parse("https://hooks.slack.com/fail")?,
            slack_policy,
            ImWebhookFormat::Slack,
        )?;
        assert!(matches!(
            slack_fail.send(&msg).await,
            Err(NotificationError::RateLimited { .. })
        ));

        Ok(())
    }

    #[tokio::test]
    async fn im_channel_parses_http_429_retry_after_delta_and_http_date()
    -> Result<(), Box<dyn std::error::Error>> {
        let app = axum::Router::new()
            .route(
                "/delta",
                post(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(header::RETRY_AFTER, HeaderValue::from_static("37"))],
                        "slow down secret=hidden",
                    )
                }),
            )
            .route(
                "/http-date",
                post(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(
                            header::RETRY_AFTER,
                            HeaderValue::from_static("Tue, 14 Nov 2023 22:14:20 GMT"),
                        )],
                        "slow down",
                    )
                }),
            );

        let transport = svrkit_testing::http_client_from_router(HttpClientConfig::default(), app);
        let policy = OutboundUrlPolicy::default().allow_host("hooks.slack.com");
        let fixed_clock = EpochClock::fixed(EpochMs::from_secs(1_700_000_000));
        let msg = test_message()?;

        let delta_ch = ImWebhookChannel::new(
            transport.clone(),
            HttpBaseUrl::parse("https://hooks.slack.com/delta")?,
            policy.clone(),
            ImWebhookFormat::Slack,
        )?
        .with_clock(fixed_clock.clone());
        let err = delta_ch.send(&msg).await.err();
        assert!(matches!(
            err,
            Some(NotificationError::RateLimited {
                retry_after_secs: Some(37),
                ..
            })
        ));
        assert!(!format!("{err:?}").contains("hidden"));

        let date_ch = ImWebhookChannel::new(
            transport,
            HttpBaseUrl::parse("https://hooks.slack.com/http-date")?,
            policy,
            ImWebhookFormat::Slack,
        )?
        .with_clock(fixed_clock);
        assert!(matches!(
            date_ch.send(&msg).await,
            Err(NotificationError::RateLimited {
                retry_after_secs: Some(60),
                ..
            })
        ));
        Ok(())
    }
}

#![forbid(unsafe_code)]
//! Multi-channel notification primitives for `svrkit`:
//! - **Zero-Tokio pure core** (always enabled): validated [`NotificationMessage`], bounded
//!   single-pass [`render_template`] with context-aware escaping, constant-time HMAC-SHA256
//!   webhook/IM signing, fail-closed [`OutboundUrlPolicy`], and extensible [`NotificationChannel`]
//!   + [`ChannelRouter`].
//! - **Optional HTTP providers** (`http` feature): [`WebhookChannel`], [`ImWebhookChannel`]
//!   (Slack / Feishu / WeCom / DingTalk), and [`HttpEmailChannel`] (pluggable [`EmailApiCodec`]
//!   with built-in Resend and Postmark codecs) over `svrkit-http-client::JsonTransport`.

pub mod channel;
#[cfg(feature = "http")]
pub mod providers;
mod pure;

#[expect(
    deprecated,
    reason = "re-export deprecated BoxNotifyFuture alias until 0.5"
)]
pub use channel::{AsyncNotificationChannel, BoxNotifyFuture, ChannelRouter, NotificationChannel};
#[cfg(feature = "http")]
pub use providers::{
    EmailApiCodec, HttpEmailChannel, ImWebhookChannel, ImWebhookFormat, PostmarkEmailCodec,
    ResendEmailCodec, WebhookChannel, WebhookChannelConfig,
};
#[expect(
    deprecated,
    reason = "re-export deprecated TemplateError alias until 0.5"
)]
pub use pure::{
    ChannelKind, DEFAULT_MAX_TEMPLATE_BYTES, MAX_NOTIFICATION_BODY_BYTES,
    MAX_NOTIFICATION_RECIPIENT_LEN, MAX_NOTIFICATION_SUBJECT_LEN, NotificationDeliveryResult,
    NotificationError, NotificationMessage, NotificationSeverity, NotifyTemplateError,
    OutboundUrlError, OutboundUrlPolicy, TemplateError, TemplateEscape, render_template,
    sign_dingtalk_timestamp, sign_feishu_timestamp,
};

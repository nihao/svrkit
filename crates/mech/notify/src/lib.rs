#![forbid(unsafe_code)]
//! Multi-channel notification primitives for `svrkit`:
//! - **Zero-Tokio pure core** (always enabled): validated [`NotificationMessage`], bounded
//!   single-pass [`render_template`] with context-aware escaping, constant-time HMAC-SHA256
//!   webhook/IM signing, fail-closed [`OutboundUrlPolicy`], and extensible [`NotificationChannel`]
//!   + [`ChannelRouter`].
//! - **Optional HTTP providers** (`http` feature): [`WebhookChannel`], [`ImWebhookChannel`]
//!   (Slack / Feishu / WeCom / DingTalk), and [`HttpEmailChannel`] (pluggable [`EmailApiCodec`]
//!   with built-in Resend and Postmark codecs) over `svrkit-http-client::JsonTransport`.

mod message;
pub mod port;
#[cfg(feature = "http")]
pub mod providers;
mod signing;
mod template;

pub use message::{
    ChannelKind, MAX_NOTIFICATION_BODY_BYTES, MAX_NOTIFICATION_RECIPIENT_LEN,
    MAX_NOTIFICATION_SUBJECT_LEN, NotificationDeliveryResult, NotificationError,
    NotificationMessage, NotificationSeverity,
};
pub use port::{ChannelRouter, DynNotificationChannel, NotificationChannel};
#[cfg(feature = "http")]
pub use providers::{
    EmailApiCodec, HttpEmailChannel, ImWebhookChannel, ImWebhookFormat, PostmarkEmailCodec,
    ResendEmailCodec, WebhookChannel, WebhookChannelConfig,
};
pub use signing::{sign_dingtalk_timestamp, sign_feishu_timestamp};
pub use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};
pub use template::{
    DEFAULT_MAX_TEMPLATE_BYTES, NotifyTemplateError, TemplateEscape, render_template,
};

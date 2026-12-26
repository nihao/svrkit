//! Pure zero-Tokio notification core: validated messages, bounded template rendering,
//! constant-time webhook signatures, and fail-closed outbound URL policy (re-exported from
//! `svrkit-http`).

pub mod message;
pub mod policy {
    pub use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};
}
pub mod signing;
pub mod template;

pub use message::{
    ChannelKind, MAX_NOTIFICATION_BODY_BYTES, MAX_NOTIFICATION_RECIPIENT_LEN,
    MAX_NOTIFICATION_SUBJECT_LEN, NotificationDeliveryResult, NotificationError,
    NotificationMessage, NotificationSeverity,
};
pub use signing::{
    WebhookSignatureError, sign_dingtalk_timestamp, sign_feishu_timestamp, sign_webhook_payload,
    verify_webhook_signature,
};
pub use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};
pub use template::{DEFAULT_MAX_TEMPLATE_BYTES, TemplateError, TemplateEscape, render_template};

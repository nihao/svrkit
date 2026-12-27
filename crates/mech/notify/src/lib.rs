#![forbid(unsafe_code)]
//! Vendor-free multi-channel notification mechanism for `svrkit`:
//! - **Zero-Tokio pure core** (always enabled): validated dual-body [`NotificationMessage`]
//!   with 100%-private fields and bounded metadata, bounded single-pass [`render_template`]
//!   with context-aware HTML/URL/JSON/Markdown/Slack escaping, fail-closed [`OutboundUrlPolicy`],
//!   and extensible [`NotificationChannel`] + [`ChannelRouter`].
//! - **Optional transactional outbox bridges** (`postgres` / `sqlite` features):
//!   [`PgNotifyOutboxExt`] and [`SqliteNotifyOutboxExt`] atomically enqueuing notifications into
//!   the database outbox inside active domain transactions.
//!
//! # Non-Goals
//! - Contains zero vendor-specific HTTP providers (Slack, Feishu, WeCom, DingTalk, Resend,
//!   Postmark, and generic signed webhooks live in L5 `svrkit-notify-channels`).

mod message;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub mod outbox;
pub mod port;
mod template;

pub use message::{
    ChannelKind, MAX_DEDUP_KEY_LEN, MAX_METADATA_ENTRIES, MAX_METADATA_KEY_LEN,
    MAX_METADATA_VALUE_LEN, MAX_NOTIFICATION_BODY_BYTES, MAX_NOTIFICATION_RECIPIENT_LEN,
    MAX_NOTIFICATION_SUBJECT_LEN, MessageBody, NotificationDeliveryResult, NotificationError,
    NotificationMessage, NotificationSeverity,
};
#[cfg(feature = "postgres")]
pub use outbox::PgNotifyOutboxExt;
#[cfg(feature = "sqlite")]
pub use outbox::SqliteNotifyOutboxExt;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
pub use outbox::{build_notification_outbox_spec, decode_notification_from_outbox_payload};
pub use port::{ChannelRouter, DynNotificationChannel, NotificationChannel};
pub use svrkit_http::{OutboundUrlError, OutboundUrlPolicy};
pub use template::{
    DEFAULT_MAX_TEMPLATE_BYTES, NotifyTemplateError, TemplateEscape, render_template,
};

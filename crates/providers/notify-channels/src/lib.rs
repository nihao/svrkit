#![forbid(unsafe_code)]
//! L5 HTTP notification channel provider implementations for `svrkit-notify` over hardened
//! `svrkit-http-client::HttpClient` and fail-closed [`svrkit_http::OutboundUrlPolicy`]:
//! - [`im`]: Slack, Feishu/Lark, WeCom, and DingTalk custom bot webhooks with HTTP-200 business
//!   error code classification and constant-time HMAC signing ([`signing`]).
//! - [`email`]: pluggable [`EmailApiCodec`] with built-in [`ResendEmailCodec`] and
//!   [`PostmarkEmailCodec`] supporting dual plain-text + HTML bodies.
//! - [`webhook`]: generic HMAC-SHA256 `t=...,v1=...` signed JSON webhook delivery.
//! - [`error`]: RFC 9110 `429 Retry-After` (delta-seconds & HTTP-date) header parsing and
//!   sanitized transport error mapping.
//!
//! # Non-Goals
//! - Does not define vendor-agnostic notification domain types, templates, or database outbox
//!   bridges (owned by L4 `svrkit-notify`).
//! - Never embeds raw webhook URLs, API tokens, signing secrets, or raw upstream response bodies
//!   in error strings or `Debug` output.

pub mod email;
pub mod error;
pub mod im;
pub mod signing;
pub mod webhook;

pub use email::{EmailApiCodec, HttpEmailChannel, PostmarkEmailCodec, ResendEmailCodec};
pub use error::parse_retry_after_header;
pub use im::{ImWebhookChannel, ImWebhookFormat};
pub use signing::{sign_dingtalk_timestamp, sign_feishu_timestamp};
pub use webhook::{WebhookChannel, WebhookChannelConfig};

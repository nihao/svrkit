//! Optional HTTP-backed notification channel providers (`http` feature) reusing
//! `svrkit-http-client::JsonTransport` with fail-closed [`crate::OutboundUrlPolicy`].

pub mod email;
mod error;
pub mod im;
pub mod webhook;

pub use email::{EmailApiCodec, HttpEmailChannel, PostmarkEmailCodec, ResendEmailCodec};
pub(crate) use error::map_transport_error;
pub use im::{ImWebhookChannel, ImWebhookFormat};
pub use webhook::{WebhookChannel, WebhookChannelConfig};

//! Shared HTTP transport error mapping for optional notification channel providers.

use svrkit_core::RetryClass;
use svrkit_http_client::{TransportError, classify_http_status};

use crate::message::NotificationError;

pub(crate) fn map_transport_error(provider: &str, err: TransportError) -> NotificationError {
    match err {
        TransportError::HttpStatus { status } => match status {
            401 | 403 => {
                NotificationError::AuthFailed(format!("{provider} rejected credentials ({status})"))
            }
            429 => NotificationError::RateLimited {
                retry_after_secs: None,
                message: format!("{provider} rate limited request (429)"),
            },
            code => match classify_http_status(code) {
                RetryClass::Transient | RetryClass::UnknownOutcome => NotificationError::Transient(
                    format!("{provider} returned retryable HTTP {code}"),
                ),
                RetryClass::Permanent => NotificationError::Permanent(format!(
                    "{provider} rejected request with HTTP {code}"
                )),
            },
        },
        TransportError::FirstByteTimeout { .. }
        | TransportError::ChunkIdleTimeout { .. }
        | TransportError::TotalWallTimeout { .. }
        | TransportError::Transport { .. } => {
            NotificationError::Transient(format!("{provider}: {err}"))
        }
        other => NotificationError::Permanent(format!("{provider}: {other}")),
    }
}

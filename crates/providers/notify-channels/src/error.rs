//! Shared HTTP transport error mapping and RFC 9110 `429 Retry-After` header parsing for
//! notification channel providers.

use std::time::SystemTime;

use bytes::Bytes;
use serde::Serialize;
use svrkit_core::{EpochSecs, RetryClass};
use svrkit_http_client::{
    HttpBaseUrl, HttpClient, Method, RawHttpResponse, RequestOptions, TransportError,
    classify_http_status,
};
use svrkit_notify::NotificationError;

/// Parses an RFC 9110 §10.2.3 `Retry-After` header value into relative delay seconds against
/// `now`, supporting both non-negative integer delta-seconds and HTTP-date timestamps
/// (IMF-fixdate, RFC 850, and asctime).
#[must_use]
pub fn parse_retry_after_header(value: &str, now: EpochSecs) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(delta_secs) = trimmed.parse::<u64>() {
        return Some(delta_secs);
    }
    let target = httpdate::parse_http_date(trimmed).ok()?;
    let target_secs = match target.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(dur) => dur.as_secs(),
        Err(_) => return Some(0),
    };
    let now_secs = u64::try_from(now.as_secs()).unwrap_or(0);
    Some(target_secs.saturating_sub(now_secs))
}

/// Maps a low-level [`TransportError`] from [`HttpClient`] into a sanitized [`NotificationError`].
pub(crate) fn map_transport_error(provider: &str, err: TransportError) -> NotificationError {
    match err {
        TransportError::HttpStatus { status } => map_http_status(provider, status, None),
        TransportError::OutboundPolicyDenied { reason } => {
            NotificationError::PolicyDenied(format!("{provider}: {reason}"))
        }
        TransportError::FirstByteTimeout { .. }
        | TransportError::ChunkIdleTimeout { .. }
        | TransportError::TotalWallTimeout { .. }
        | TransportError::Transport { .. } => {
            NotificationError::Transient(format!("{provider}: {err}"))
        }
        other => NotificationError::Permanent(format!("{provider}: {other}")),
    }
}

/// Validates a [`RawHttpResponse`] status code, parsing `Retry-After` on HTTP `429` without
/// exposing raw upstream response bodies or credentials.
pub(crate) fn check_raw_response(
    provider: &str,
    resp: &RawHttpResponse,
    now: EpochSecs,
) -> Result<(), NotificationError> {
    if resp.is_success() {
        return Ok(());
    }
    let retry_after_secs = (resp.status() == 429)
        .then(|| resp.header("retry-after"))
        .flatten()
        .and_then(|raw| parse_retry_after_header(raw, now));
    Err(map_http_status(provider, resp.status(), retry_after_secs))
}

fn map_http_status(
    provider: &str,
    status: u16,
    retry_after_secs: Option<u64>,
) -> NotificationError {
    match status {
        401 | 403 => {
            NotificationError::AuthFailed(format!("{provider} rejected credentials ({status})"))
        }
        429 => NotificationError::RateLimited {
            retry_after_secs,
            message: format!("{provider} rate limited request (429)"),
        },
        code => match classify_http_status(code) {
            RetryClass::Transient | RetryClass::UnknownOutcome => {
                NotificationError::Transient(format!("{provider} returned retryable HTTP {code}"))
            }
            RetryClass::Permanent => NotificationError::Permanent(format!(
                "{provider} rejected request with HTTP {code}"
            )),
        },
    }
}

/// Sends a JSON `POST` via [`HttpClient::send_raw`] so non-2xx responses (notably HTTP `429`
/// with `Retry-After`) preserve response headers for structured error classification.
pub(crate) async fn post_json_raw_text<B: Serialize + ?Sized>(
    transport: &HttpClient,
    provider: &str,
    endpoint: &HttpBaseUrl,
    payload: &B,
    options: &RequestOptions,
    now: EpochSecs,
) -> Result<String, NotificationError> {
    let body_bytes = serde_json::to_vec(payload)
        .map_err(|err| NotificationError::Permanent(format!("{provider}: {err}")))?;
    let resp = transport
        .send_raw(
            Method::POST,
            endpoint,
            Some(Bytes::from(body_bytes)),
            options,
        )
        .await
        .map_err(|err| map_transport_error(provider, err))?;
    check_raw_response(provider, &resp, now)?;
    let text = std::str::from_utf8(resp.body()).map_err(|_| {
        NotificationError::Transient(format!("{provider} returned non-UTF-8 HTTP response body"))
    })?;
    Ok(text.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_retry_after_handles_delta_seconds_and_http_dates() {
        // 2023-11-14T22:13:20Z = 1_700_000_000
        let now = EpochSecs::from_secs(1_700_000_000);

        assert_eq!(parse_retry_after_header("45", now), Some(45));
        assert_eq!(parse_retry_after_header("  0  ", now), Some(0));
        // 2023-11-14T22:14:20Z = now + 60s
        assert_eq!(
            parse_retry_after_header("Tue, 14 Nov 2023 22:14:20 GMT", now),
            Some(60)
        );
        // Past HTTP-date saturates to 0 seconds.
        assert_eq!(
            parse_retry_after_header("Tue, 14 Nov 2023 22:10:00 GMT", now),
            Some(0)
        );
        assert_eq!(parse_retry_after_header("", now), None);
        assert_eq!(parse_retry_after_header("-10", now), None);
        assert_eq!(parse_retry_after_header("not-a-date", now), None);
    }
}

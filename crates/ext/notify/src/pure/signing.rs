//! Pure constant-time HMAC-SHA256 webhook and IM bot signing helpers.

use svrkit_core::crypto::{base64_std_encode, hmac_sha256};
use svrkit_core::{EpochSecs, SecretString};
use svrkit_http::webhook::{
    DEFAULT_WEBHOOK_SIGNATURE_HEADER, ReplayWindow, WebhookVerificationError,
    sign_hmac_webhook_payload, verify_hmac_webhook_header,
};

/// Verification errors returned by [`verify_webhook_signature`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebhookSignatureError {
    #[error("malformed webhook signature header")]
    MalformedHeader,
    #[error("webhook signature timestamp outside allowed replay window")]
    TimestampOutOfWindow,
    #[error("webhook signature digest mismatch")]
    SignatureMismatch,
}

/// Computes a standard `t=<unix_secs>,v1=<hex_hmac_sha256>` webhook signature over
/// `"{timestamp}.{payload}"`.
#[must_use]
pub fn sign_webhook_payload(secret: &SecretString, timestamp: EpochSecs, payload: &[u8]) -> String {
    sign_hmac_webhook_payload(secret, timestamp, payload)
}

/// Verifies a `t=<unix_secs>,v1=<hex>` webhook signature header in constant time with a
/// bounded replay skew window (`|now - timestamp| <= max_skew_secs`).
pub fn verify_webhook_signature(
    secret: &SecretString,
    header: &str,
    payload: &[u8],
    now: EpochSecs,
    max_skew_secs: i64,
) -> Result<(), WebhookSignatureError> {
    let window = ReplayWindow::from_secs(u64::try_from(max_skew_secs.max(0)).unwrap_or(0));
    verify_hmac_webhook_header(
        core::slice::from_ref(secret),
        DEFAULT_WEBHOOK_SIGNATURE_HEADER,
        header,
        payload,
        now.to_ms(),
        window,
    )
    .map(|_| ())
    .map_err(|err| match err {
        WebhookVerificationError::TimestampOutOfWindow => {
            WebhookSignatureError::TimestampOutOfWindow
        }
        WebhookVerificationError::InvalidSignature => WebhookSignatureError::SignatureMismatch,
        _ => WebhookSignatureError::MalformedHeader,
    })
}

/// Computes a Feishu/Lark custom bot signature (`Base64(HMAC-SHA256(key="{ts}\n{secret}", msg=""))`).
#[must_use]
pub fn sign_feishu_timestamp(secret: &SecretString, timestamp_secs: i64) -> String {
    let key = format!("{timestamp_secs}\n{}", secret.expose_secret());
    let mac = hmac_sha256(key.as_bytes(), b"");
    base64_std_encode(&mac)
}

/// Computes a DingTalk custom bot signature (`Base64(HMAC-SHA256(key=secret, msg="{ts_ms}\n{secret}"))`).
#[must_use]
pub fn sign_dingtalk_timestamp(secret: &SecretString, timestamp_ms: i64) -> String {
    let string_to_sign = format!("{timestamp_ms}\n{}", secret.expose_secret());
    let mac = hmac_sha256(secret.expose_secret().as_bytes(), string_to_sign.as_bytes());
    base64_std_encode(&mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signature_roundtrips_and_enforces_replay_window() {
        let secret = SecretString::from_str_value("whsec_test_key");
        let ts = EpochSecs(1_700_000_000);
        let payload = br#"{"event":"approval.approved"}"#;

        let header = sign_webhook_payload(&secret, ts, payload);
        assert!(
            verify_webhook_signature(&secret, &header, payload, EpochSecs(1_700_000_120), 300)
                .is_ok()
        );

        assert_eq!(
            verify_webhook_signature(&secret, &header, payload, EpochSecs(1_700_000_500), 300),
            Err(WebhookSignatureError::TimestampOutOfWindow)
        );
        assert_eq!(
            verify_webhook_signature(&secret, &header, br#"{"event":"tampered"}"#, ts, 300),
            Err(WebhookSignatureError::SignatureMismatch)
        );
        assert_eq!(
            verify_webhook_signature(&secret, "invalid", payload, ts, 300),
            Err(WebhookSignatureError::MalformedHeader)
        );
    }

    #[test]
    fn feishu_and_dingtalk_signatures_are_deterministic_base64() {
        let secret = SecretString::from_str_value("bot-secret");
        let f1 = sign_feishu_timestamp(&secret, 1_700_000_000);
        let f2 = sign_feishu_timestamp(&secret, 1_700_000_000);
        assert_eq!(f1, f2);
        assert_eq!(f1.len(), 44);

        let d1 = sign_dingtalk_timestamp(&secret, 1_700_000_000_000);
        let d2 = sign_dingtalk_timestamp(&secret, 1_700_000_000_000);
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 44);
    }
}

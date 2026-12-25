//! Pure constant-time HMAC-SHA256 webhook and IM bot signing helpers.

use svrkit_core::crypto::{base64_std_encode, constant_time_eq, hex_lower, hmac_sha256};
use svrkit_core::{EpochSecs, SecretString};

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
    let ts_str = timestamp.as_secs().to_string();
    let mut signed_bytes = Vec::with_capacity(ts_str.len() + 1 + payload.len());
    signed_bytes.extend_from_slice(ts_str.as_bytes());
    signed_bytes.push(b'.');
    signed_bytes.extend_from_slice(payload);
    let mac = hmac_sha256(secret.expose_secret().as_bytes(), &signed_bytes);
    format!("t={ts_str},v1={}", hex_lower(&mac))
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
    let mut parsed_ts: Option<i64> = None;
    let mut parsed_v1: Option<&str> = None;

    for part in header.split(',') {
        let part = part.trim();
        if let Some(ts) = part.strip_prefix("t=") {
            parsed_ts = ts.parse::<i64>().ok();
        } else if let Some(sig) = part.strip_prefix("v1=") {
            parsed_v1 = Some(sig);
        }
    }

    let (Some(ts), Some(sig_hex)) = (parsed_ts, parsed_v1) else {
        return Err(WebhookSignatureError::MalformedHeader);
    };
    if sig_hex.len() != 64 || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WebhookSignatureError::MalformedHeader);
    }

    let skew = now.as_secs().saturating_sub(ts).saturating_abs();
    if skew > max_skew_secs.max(0) {
        return Err(WebhookSignatureError::TimestampOutOfWindow);
    }

    let expected = sign_webhook_payload(secret, EpochSecs(ts), payload);
    let expected_hex = expected.split_once(",v1=").map_or("", |(_, hex)| hex);

    if constant_time_eq(
        sig_hex.to_ascii_lowercase().as_bytes(),
        expected_hex.as_bytes(),
    ) {
        Ok(())
    } else {
        Err(WebhookSignatureError::SignatureMismatch)
    }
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

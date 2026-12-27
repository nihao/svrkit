//! Pure constant-time HMAC-SHA256 IM bot signing helpers (Feishu/Lark and DingTalk).
//!
//! For generic webhook HMAC signing and verification (`t=<unix_secs>,v1=<hex>`), use
//! `svrkit_http::webhook::{sign_hmac_webhook_payload, verify_hmac_webhook_header}` directly.

use svrkit_core::SecretString;
use svrkit_core::crypto::{base64_std_encode, hmac_sha256};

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

//! Configuration and outbound egress policy for WeChat Pay v3 (100% private fields with
//! validated builders and getters).

use std::collections::BTreeMap;
use std::fmt;

use svrkit_core::SecretString;
use svrkit_core::aead::AEAD_KEY_LEN;
use svrkit_http::{OutboundUrlPolicy, ReplayWindow};

use super::crypto::is_valid_auth_header_token;
use crate::error::{WechatCryptoError, WechatPayError};

/// Stable provider identifier stored in `payment_intents.provider` and `payment_provider_events.provider`.
pub const WECHAT_PAY_PROVIDER: &str = "wechat_pay_v3";

/// Official WeChat Pay v3 API origin.
pub const DEFAULT_WECHAT_PAY_API_BASE_URL: &str = "https://api.mch.weixin.qq.com";

/// Validated configuration for the WeChat Pay v3 JSAPI / MiniProgram adapter (100% private fields).
///
/// Prefers WeChat Pay Public Key mode (`PUB_KEY_ID_*` SPKI PEM keys) and supports zero-downtime
/// key rotation by indexing `platform_public_keys` by `Wechatpay-Serial`.
///
/// [`fmt::Debug`] is redacted and never prints `merchant_private_key_pem` or `api_v3_key`.
#[derive(Clone)]
pub struct WechatPayConfig {
    app_id: String,
    mch_id: String,
    mch_serial_no: String,
    merchant_private_key_pem: SecretString,
    api_v3_key: SecretString,
    /// Map of `Wechatpay-Serial` (e.g. `PUB_KEY_ID_...`) -> SPKI PEM public key.
    platform_public_keys: BTreeMap<String, String>,
    api_base_url: String,
    notify_url: Option<String>,
    outbound_policy: OutboundUrlPolicy,
    replay_window: ReplayWindow,
    verify_response_signatures: bool,
}

impl fmt::Debug for WechatPayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WechatPayConfig")
            .field("app_id", &self.app_id)
            .field("mch_id", &self.mch_id)
            .field("mch_serial_no", &self.mch_serial_no)
            .field("merchant_private_key_pem", &"[REDACTED]")
            .field("api_v3_key", &"[REDACTED]")
            .field(
                "platform_public_key_ids",
                &self.platform_public_keys.keys().collect::<Vec<_>>(),
            )
            .field("api_base_url", &self.api_base_url)
            .field("notify_url", &self.notify_url)
            .field(
                "verify_response_signatures",
                &self.verify_response_signatures,
            )
            .finish()
    }
}

impl WechatPayConfig {
    /// Builds a validated, production-hardened WeChat Pay v3 configuration pinned to
    /// `https://api.mch.weixin.qq.com` with strict HTTPS-only outbound URL policy.
    pub fn new(
        app_id: impl Into<String>,
        mch_id: impl Into<String>,
        mch_serial_no: impl Into<String>,
        merchant_private_key_pem: SecretString,
        api_v3_key: SecretString,
        platform_public_keys: BTreeMap<String, String>,
    ) -> Result<Self, WechatPayError> {
        let app_id = app_id.into().trim().to_owned();
        let mch_id = mch_id.into().trim().to_owned();
        let mch_serial_no = mch_serial_no.into().trim().to_owned();
        if app_id.is_empty() || app_id.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(WechatPayError::InvalidConfig {
                field: "app_id",
                reason: "must be non-empty and contain no control characters",
            });
        }
        if !is_valid_auth_header_token(&mch_id) {
            return Err(WechatPayError::InvalidConfig {
                field: "mch_id",
                reason: "must be a non-empty valid Authorization header token",
            });
        }
        if !is_valid_auth_header_token(&mch_serial_no) {
            return Err(WechatPayError::InvalidConfig {
                field: "mch_serial_no",
                reason: "must be a non-empty valid Authorization header token",
            });
        }
        if api_v3_key.expose_secret().len() != AEAD_KEY_LEN {
            return Err(WechatPayError::Crypto(
                WechatCryptoError::InvalidApiV3KeyLength,
            ));
        }
        if platform_public_keys.is_empty() {
            return Err(WechatPayError::Crypto(
                WechatCryptoError::EmptyPlatformKeyRing,
            ));
        }
        Ok(Self {
            app_id,
            mch_id,
            mch_serial_no,
            merchant_private_key_pem,
            api_v3_key,
            platform_public_keys,
            api_base_url: DEFAULT_WECHAT_PAY_API_BASE_URL.to_owned(),
            notify_url: None,
            outbound_policy: default_wechat_pay_outbound_policy(),
            replay_window: ReplayWindow::default(),
            verify_response_signatures: true,
        })
    }

    pub fn with_api_base_url(
        mut self,
        api_base_url: impl Into<String>,
    ) -> Result<Self, WechatPayError> {
        let url = api_base_url.into().trim().trim_end_matches('/').to_owned();
        if url.is_empty() {
            return Err(WechatPayError::InvalidConfig {
                field: "api_base_url",
                reason: "must not be empty",
            });
        }
        self.api_base_url = url;
        Ok(self)
    }

    pub fn with_notify_url(
        mut self,
        notify_url: impl Into<String>,
    ) -> Result<Self, WechatPayError> {
        let url = notify_url.into().trim().to_owned();
        if url.is_empty() {
            return Err(WechatPayError::InvalidConfig {
                field: "notify_url",
                reason: "must not be empty",
            });
        }
        self.notify_url = Some(url);
        Ok(self)
    }

    #[must_use]
    pub fn with_outbound_policy(mut self, policy: OutboundUrlPolicy) -> Self {
        self.outbound_policy = policy;
        self
    }

    #[must_use]
    pub const fn with_replay_window(mut self, replay_window: ReplayWindow) -> Self {
        self.replay_window = replay_window;
        self
    }

    #[must_use]
    pub const fn with_verify_response_signatures(mut self, verify: bool) -> Self {
        self.verify_response_signatures = verify;
        self
    }

    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    #[must_use]
    pub fn mch_id(&self) -> &str {
        &self.mch_id
    }

    #[must_use]
    pub fn mch_serial_no(&self) -> &str {
        &self.mch_serial_no
    }

    #[must_use]
    pub const fn merchant_private_key_pem(&self) -> &SecretString {
        &self.merchant_private_key_pem
    }

    #[must_use]
    pub const fn api_v3_key(&self) -> &SecretString {
        &self.api_v3_key
    }

    #[must_use]
    pub const fn platform_public_keys(&self) -> &BTreeMap<String, String> {
        &self.platform_public_keys
    }

    #[must_use]
    pub fn api_base_url(&self) -> &str {
        &self.api_base_url
    }

    #[must_use]
    pub fn notify_url(&self) -> Option<&str> {
        self.notify_url.as_deref()
    }

    #[must_use]
    pub const fn outbound_policy(&self) -> &OutboundUrlPolicy {
        &self.outbound_policy
    }

    #[must_use]
    pub const fn replay_window(&self) -> ReplayWindow {
        self.replay_window
    }

    #[must_use]
    pub const fn verify_response_signatures(&self) -> bool {
        self.verify_response_signatures
    }
}

/// Strict default outbound egress allowlist permitting only HTTPS to WeChat Pay v3 endpoints.
#[must_use]
pub fn default_wechat_pay_outbound_policy() -> OutboundUrlPolicy {
    OutboundUrlPolicy::new()
        .allow_host("api.mch.weixin.qq.com")
        .allow_host("api2.mch.weixin.qq.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_validates_fields_and_redacts_secrets_in_debug()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut keys = BTreeMap::new();
        keys.insert("PUB_KEY_ID_1".to_owned(), "pem-placeholder".to_owned());
        let cfg = WechatPayConfig::new(
            "wx-app-1",
            "1900000109",
            "SERIAL123",
            SecretString::from_str_value("private-key-secret"),
            SecretString::from_str_value("0123456789abcdef0123456789abcdef"),
            keys.clone(),
        )?
        .with_notify_url("https://merchant.example.com/webhooks/wechat")?;

        assert_eq!(cfg.app_id(), "wx-app-1");
        assert_eq!(cfg.mch_id(), "1900000109");
        assert_eq!(cfg.mch_serial_no(), "SERIAL123");
        assert_eq!(cfg.api_base_url(), DEFAULT_WECHAT_PAY_API_BASE_URL);
        assert_eq!(
            cfg.notify_url(),
            Some("https://merchant.example.com/webhooks/wechat")
        );
        assert!(cfg.verify_response_signatures());
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("private-key-secret"));
        assert!(!dbg.contains("0123456789abcdef0123456789abcdef"));

        // Invalid APIv3 key length rejected.
        let bad_key = WechatPayConfig::new(
            "wx-app-1",
            "1900000109",
            "SERIAL123",
            SecretString::from_str_value("k"),
            SecretString::from_str_value("too-short"),
            keys,
        );
        assert!(matches!(
            bad_key,
            Err(WechatPayError::Crypto(
                WechatCryptoError::InvalidApiV3KeyLength
            ))
        ));
        Ok(())
    }
}

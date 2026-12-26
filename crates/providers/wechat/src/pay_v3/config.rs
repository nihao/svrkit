//! Configuration and outbound egress policy for WeChat Pay v3.

use std::collections::BTreeMap;
use std::fmt;

use svrkit_core::SecretString;
use svrkit_http::{OutboundUrlPolicy, ReplayWindow};

/// Stable provider identifier stored in `payment_intents.provider` and `payment_provider_events.provider`.
pub const WECHAT_PAY_PROVIDER: &str = "wechat_pay_v3";

/// Official WeChat Pay v3 API origin.
pub const DEFAULT_WECHAT_PAY_API_BASE_URL: &str = "https://api.mch.weixin.qq.com";

/// Configuration for the WeChat Pay v3 JSAPI / MiniProgram adapter.
///
/// Prefers WeChat Pay Public Key mode (`PUB_KEY_ID_*` SPKI PEM keys) and supports zero-downtime
/// key rotation by indexing `platform_public_keys` by `Wechatpay-Serial`.
///
/// [`fmt::Debug`] is redacted and never prints `merchant_private_key_pem` or `api_v3_key`.
#[derive(Clone)]
pub struct WechatPayConfig {
    pub app_id: String,
    pub mch_id: String,
    pub mch_serial_no: String,
    pub merchant_private_key_pem: SecretString,
    pub api_v3_key: SecretString,
    /// Map of `Wechatpay-Serial` (e.g. `PUB_KEY_ID_...`) -> SPKI PEM public key.
    pub platform_public_keys: BTreeMap<String, String>,
    pub api_base_url: String,
    pub notify_url: Option<String>,
    pub outbound_policy: OutboundUrlPolicy,
    pub replay_window: ReplayWindow,
    pub verify_response_signatures: bool,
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
    /// Builds a production-hardened WeChat Pay v3 configuration pinned to
    /// `https://api.mch.weixin.qq.com` with strict HTTPS-only outbound URL policy.
    #[must_use]
    pub fn new(
        app_id: impl Into<String>,
        mch_id: impl Into<String>,
        mch_serial_no: impl Into<String>,
        merchant_private_key_pem: SecretString,
        api_v3_key: SecretString,
        platform_public_keys: BTreeMap<String, String>,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            mch_id: mch_id.into(),
            mch_serial_no: mch_serial_no.into(),
            merchant_private_key_pem,
            api_v3_key,
            platform_public_keys,
            api_base_url: DEFAULT_WECHAT_PAY_API_BASE_URL.to_owned(),
            notify_url: None,
            outbound_policy: default_wechat_pay_outbound_policy(),
            replay_window: ReplayWindow::default(),
            verify_response_signatures: true,
        }
    }

    #[must_use]
    pub fn with_api_base_url(mut self, api_base_url: impl Into<String>) -> Self {
        self.api_base_url = api_base_url.into();
        self
    }

    #[must_use]
    pub fn with_notify_url(mut self, notify_url: impl Into<String>) -> Self {
        self.notify_url = Some(notify_url.into());
        self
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
}

/// Strict default outbound egress allowlist permitting only HTTPS to WeChat Pay v3 endpoints.
#[must_use]
pub fn default_wechat_pay_outbound_policy() -> OutboundUrlPolicy {
    OutboundUrlPolicy::new()
        .allow_host("api.mch.weixin.qq.com")
        .allow_host("api2.mch.weixin.qq.com")
}

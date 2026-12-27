#![forbid(unsafe_code)]
//! WeChat ecosystem provider adapter for `svrkit` (`role = "provider"`):
//! - **Zero-Tokio default**: Mini Program wire codecs ([`miniapp`]), generic zero-`unsafe`
//!   FIPS-197 AES-128-CBC encrypted Mini Program payload decryption ([`decrypt_miniapp_data`]),
//!   and `session_key` AES-256-GCM custody helpers.
//! - **`miniapp`**: async [`miniapp::HttpWechatMiniAppClient`] implementing
//!   [`miniapp::WechatCodeExchange`] and [`miniapp::WechatMiniAppClient`] over
//!   `svrkit-http-client` + `SingleflightTokenCache` with validated 100%-private
//!   [`miniapp::WechatMiniAppConfig`].
//! - **`pay-v3`**: WeChat Pay v3 JSAPI / MiniProgram [`pay_v3::WechatPayGateway`] implementing
//!   `svrkit-payment::PaymentGateway`, validated 100%-private [`pay_v3::WechatPayConfig`],
//!   [`pay_v3::WechatWebhookVerifier`], and `AEAD_AES_256_GCM` callback decryption.

pub mod error;
pub mod miniapp;
#[cfg(feature = "pay-v3")]
pub mod pay_v3;

pub use error::{WechatApiError, WechatCryptoError, WechatPayError};
#[cfg(feature = "miniapp")]
pub use miniapp::{
    DEFAULT_WECHAT_MINIAPP_API_BASE_URL, HttpWechatMiniAppClient, WechatCodeExchange,
    WechatMiniAppClient, WechatMiniAppConfig,
};
pub use miniapp::{
    MiniappVersionType, UpdatableMsgParam, WechatActivityIdResult, WechatSessionIdentity,
    WechatSetUpdatableMsgPayload, WechatSubscribeSendPayload, decrypt_group_open_gid,
    decrypt_miniapp_data, derive_session_key_kek, open_session_key, seal_session_key_with_nonce,
};
#[cfg(feature = "pay-v3")]
pub use pay_v3::{
    DEFAULT_WECHAT_PAY_API_BASE_URL, HEADER_WECHATPAY_NONCE, HEADER_WECHATPAY_SERIAL,
    HEADER_WECHATPAY_SIGNATURE, HEADER_WECHATPAY_TIMESTAMP, WECHAT_PAY_PROVIDER,
    WechatEncryptedResource, WechatMerchantSigner, WechatPayConfig, WechatPayGateway,
    WechatPlatformKeyRing, WechatRefundAmount, WechatRefundResource, WechatSigningRequest,
    WechatTransactionAmount, WechatTransactionResource, WechatWebhookEnvelope, WechatWebhookEvent,
    WechatWebhookVerifier, decrypt_wechat_v3_resource, default_wechat_pay_outbound_policy,
    encrypt_wechat_v3_resource, parse_and_decrypt_wechat_webhook,
    parse_and_decrypt_wechat_webhook_for_merchant, random_nonce_hex, refund_to_payload,
    transaction_to_payload, verify_wechat_v3_headers, wechat_refund_status_to_status,
    wechat_trade_state_to_status,
};

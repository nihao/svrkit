//! WeChat Pay v3 JSAPI / MiniProgram gateway, RSA-SHA256 signing & verification, and AEAD
//! webhook decryption implementing `svrkit-payment::PaymentGateway` and
//! `svrkit-http::WebhookVerifier`.

mod config;
mod crypto;
mod gateway;
mod webhook;

pub use config::{
    DEFAULT_WECHAT_PAY_API_BASE_URL, WECHAT_PAY_PROVIDER, WechatPayConfig,
    default_wechat_pay_outbound_policy,
};
pub use crypto::{
    HEADER_WECHATPAY_NONCE, HEADER_WECHATPAY_SERIAL, HEADER_WECHATPAY_SIGNATURE,
    HEADER_WECHATPAY_TIMESTAMP, WechatMerchantSigner, WechatPlatformKeyRing, WechatSigningRequest,
    WechatWebhookVerifier, decrypt_wechat_v3_resource, encrypt_wechat_v3_resource,
    random_nonce_hex, verify_wechat_v3_headers,
};
pub use gateway::WechatPayGateway;
pub use webhook::{
    WechatEncryptedResource, WechatRefundAmount, WechatRefundResource, WechatTransactionAmount,
    WechatTransactionResource, WechatWebhookEnvelope, WechatWebhookEvent,
    parse_and_decrypt_wechat_webhook, parse_and_decrypt_wechat_webhook_for_merchant,
    refund_to_snapshot, transaction_to_snapshot, wechat_refund_status_to_status,
    wechat_trade_state_to_status,
};

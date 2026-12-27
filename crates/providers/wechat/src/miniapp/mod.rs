//! WeChat Mini Program pure wire codecs, generic payload/session crypto, and optional async client.

#[cfg(feature = "miniapp")]
mod client;
mod codec;
mod crypto;

#[cfg(feature = "miniapp")]
pub use client::{
    DEFAULT_WECHAT_MINIAPP_API_BASE_URL, HttpWechatMiniAppClient, WechatCodeExchange,
    WechatMiniAppClient, WechatMiniAppConfig,
};
pub use codec::{
    MiniappVersionType, UpdatableMsgParam, WechatActivityIdResult, WechatSessionIdentity,
    WechatSetUpdatableMsgPayload, WechatSubscribeSendPayload, parse_access_token_response,
    parse_activity_id_response, parse_errcode_ok, parse_jscode2session_response,
};
pub use crypto::{
    decrypt_group_open_gid, decrypt_miniapp_data, derive_session_key_kek, open_session_key,
    seal_session_key_with_nonce,
};

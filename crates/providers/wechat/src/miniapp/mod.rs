//! WeChat Mini Program pure wire codecs, group/session crypto, and optional async client.

#[cfg(feature = "miniapp")]
mod client;
mod codec;
mod crypto;

#[cfg(feature = "miniapp")]
pub use client::{HttpWechatMiniAppClient, WechatCodeExchange, WechatMiniAppClient};
pub use codec::{
    WechatActivityIdResult, WechatSessionIdentity, WechatSetUpdatableMsgPayload,
    WechatSubscribeSendPayload, parse_access_token_response, parse_activity_id_response,
    parse_errcode_ok, parse_jscode2session_response,
};
pub use crypto::{
    decrypt_group_open_gid, derive_session_key_kek, open_session_key, seal_session_key_with_nonce,
};

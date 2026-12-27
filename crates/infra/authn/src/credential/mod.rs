//! Stateless credential codecs, opaque token hashing, and optional Argon2id password hashing.

mod opaque;
#[cfg(feature = "password")]
pub mod password;
pub mod signed_token;

pub use opaque::hash_opaque_token;
pub use signed_token::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, DEFAULT_TOKEN_KEY_ID, ExpiringClaims, MAX_TOKEN_KEY_ID_LEN,
    MAX_TOKEN_LEEWAY_SECS, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec, SignedTokenConfigError,
    SignedTokenError,
};
pub use svrkit_core::crypto::constant_time_eq;

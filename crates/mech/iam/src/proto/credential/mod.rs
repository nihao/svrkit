//! Stateless credential codecs, opaque token hashing, and optional Argon2id password hashing.

#[cfg(feature = "password")]
pub mod password;
pub mod signed_token;

pub use signed_token::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, ExpiringClaims, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec,
    SignedTokenConfigError, SignedTokenError,
};
pub use svrkit_core::crypto::constant_time_eq;

/// Computes the lowercase SHA-256 hex digest of a raw opaque token for safe persistence/lookup.
///
/// Raw opaque access/refresh tokens should never be persisted in plaintext.
#[must_use]
pub fn hash_opaque_token(raw_token: &str) -> String {
    svrkit_core::crypto::sha256_hex(raw_token.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_constant_time_eq_and_hashes_opaque_tokens_without_io() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"other"));
        assert_eq!(hash_opaque_token("opaque-v1").len(), 64);
    }
}

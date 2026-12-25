#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio pure authentication protocol primitives for `svrkit`.
//!
//! This crate isolates defensive authentication decision logic from both `svrkit-core` and HTTP /
//! database adapters. Every function is synchronous, deterministic, and accepts explicit time
//! inputs (`i64` Unix epoch seconds or milliseconds) with zero implicit clocks or global state.
//!
//! # Modules
//! - [`csrf`]: Session-bound CSRF token derivation ([`derive_csrf_token`]) and constant-time
//!   verification ([`verify_csrf_token`]) supporting both domain-separated SHA-256 and keyed
//!   HMAC-SHA256 policies.
//! - [`signed_token`]: Configurable-prefix HMAC-SHA256 token codec ([`SignedTokenCodec`]) with
//!   bounded decoding, MAC-before-parse verification, and explicit epoch-second `exp` enforcement.
//! - [`session`]: Pure opaque access-session evaluation ([`evaluate_access_session`]) and
//!   RFC 9700 refresh-token rotation / family-replay revocation decisions
//!   ([`decide_refresh_rotation`]).
//!
//! # Example
//!
//! ```rust
//! use serde::{Deserialize, Serialize};
//! use svrkit_auth::{
//!     CsrfPolicy, ExpiringClaims, RefreshDecision, RefreshRotationPolicy, RefreshSessionRecord,
//!     SignedTokenCodec, decide_refresh_rotation, derive_csrf_token, hash_opaque_token,
//!     verify_csrf_token,
//! };
//!
//! // 1. Session-bound CSRF token derivation and constant-time verification.
//! let csrf_policy = CsrfPolicy::sha256_domain("app:web:csrf:v1").expect("valid policy");
//! let session_cookie = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
//! let csrf_token = derive_csrf_token(&csrf_policy, session_cookie).expect("derived");
//! verify_csrf_token(&csrf_policy, session_cookie, &csrf_token).expect("verified");
//!
//! // 2. Stateless HMAC-SHA256 signed token with configurable prefix and explicit `now_epoch_secs`.
//! #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
//! struct Claims {
//!     sub: String,
//!     exp: i64,
//! }
//! impl ExpiringClaims for Claims {
//!     fn exp_epoch_secs(&self) -> i64 {
//!         self.exp
//!     }
//! }
//!
//! let codec = SignedTokenCodec::new("TOK1", b"synthetic-32-byte-signing-secret").expect("codec");
//! let encoded = codec
//!     .encode(&Claims {
//!         sub: "u-1".to_owned(),
//!         exp: 1_700_003_600,
//!     })
//!     .expect("encoded");
//! let decoded: Claims = codec.decode(&encoded, 1_700_000_000).expect("decoded");
//! assert_eq!(decoded.sub, "u-1");
//!
//! // 3. RFC 9700 refresh token rotation & replay family revocation (apply inside one DB tx).
//! let rotation_policy = RefreshRotationPolicy::new(7_200_000, 2_592_000_000).expect("policy");
//! let old_hash = hash_opaque_token("refresh-token-v1");
//! let cur_hash = hash_opaque_token("refresh-token-v2");
//! let record = RefreshSessionRecord {
//!     session_id: "sess-1".to_owned(),
//!     subject_id: "u-1".to_owned(),
//!     subject_active: true,
//!     revoked: false,
//!     current_refresh_hash: cur_hash,
//!     previous_refresh_hash: Some(old_hash.clone()),
//!     presented_token_consumed: false,
//!     issued_at_ms: 1_000,
//!     min_issued_at_ms: None,
//!     refresh_expires_at_ms: 100_000,
//!     absolute_expires_at_ms: None,
//! };
//! assert!(matches!(
//!     decide_refresh_rotation(Some(&record), &old_hash, 50_000, &rotation_policy),
//!     RefreshDecision::RevokeFamilyAndReject { .. }
//! ));
//! ```

pub mod csrf;
pub mod session;
pub mod signed_token;

pub use csrf::{
    BASE64URL_256BIT_LEN, CsrfBindingFormat, CsrfConfigError, CsrfError, CsrfPolicy,
    MAX_CSRF_BINDING_LEN, MAX_CSRF_DOMAIN_LEN, derive_csrf_token, is_base64url_256bit_token,
    verify_csrf_token,
};
pub use session::{
    AccessSessionRecord, ActiveAccessSession, RefreshDecision, RefreshRotationPolicy,
    RefreshSessionRecord, SessionPolicyError, SessionRejectReason, decide_refresh_rotation,
    decide_refresh_rotation_at, evaluate_access_session, evaluate_access_session_at,
    hash_opaque_token,
};
pub use signed_token::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, ExpiringClaims, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec,
    SignedTokenConfigError, SignedTokenError,
};
pub use svrkit_core::crypto::constant_time_eq;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_constant_time_eq_without_io() {
        assert!(constant_time_eq(b"token", b"token"));
        assert!(!constant_time_eq(b"token", b"other"));
    }
}

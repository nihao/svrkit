#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio pure authentication protocol primitives for `svrkit`.
//!
//! This crate isolates defensive authentication decision logic from both `svrkit-core` and HTTP /
//! database adapters. Every function is synchronous, deterministic, and accepts explicit time
//! inputs (`i64` Unix epoch seconds or milliseconds) with zero implicit clocks or global state.
//!
//! # Modules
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
//!     ExpiringClaims, RefreshDecision, RefreshRotationPolicy, RefreshSessionRecord,
//!     SignedTokenCodec, decide_refresh_rotation, hash_opaque_token,
//! };
//!
//! // 1. Stateless HMAC-SHA256 signed token with configurable prefix and explicit `now_epoch_secs`.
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
//! // 2. RFC 9700 refresh token rotation & replay family revocation (apply inside one DB tx).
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

pub mod session;
pub mod signed_token;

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
mod tests;

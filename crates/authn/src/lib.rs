#![forbid(unsafe_code)]
//! Zero-I/O authentication primitives ([`principal`], [`credential`], `identity`) and optional
//! Argon2id password-hashing and first-class `svrkit-web` [`web`] authenticators.
//!
//! All pure modules operate strictly on caller-supplied facts and explicit [`EpochMs`] timestamps
//! with zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! [`EpochMs`]: svrkit_core::EpochMs

pub mod credential;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(all(feature = "password", feature = "runtime"))]
pub mod password_service;
pub mod principal;
#[cfg(feature = "web")]
pub mod web;

pub use credential::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, DEFAULT_TOKEN_KEY_ID, ExpiringClaims, MAX_TOKEN_KEY_ID_LEN,
    MAX_TOKEN_LEEWAY_SECS, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec, SignedTokenCodecError,
    SignedTokenError, hash_opaque_token,
};
#[cfg(all(feature = "password", feature = "runtime"))]
pub use password_service::{PasswordService, PasswordServiceError};
#[cfg(feature = "identity")]
pub(crate) use principal::is_valid_token;
pub use principal::{Principal, PrincipalSource};

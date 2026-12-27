#![forbid(unsafe_code)]
//! Zero-I/O authentication primitives ([`principal`], [`credential`], `identity`) and optional
//! password-hashing and Tower/Axum authentication adapters for `svrkit`.
//!
//! All pure modules operate strictly on caller-supplied facts and explicit [`EpochMs`] timestamps
//! with zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! [`EpochMs`]: svrkit_core::EpochMs

#[cfg(feature = "axum")]
pub mod axum;
pub mod credential;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(all(feature = "password", feature = "runtime"))]
pub mod password_service;
pub mod principal;
#[cfg(feature = "tower")]
pub mod tower;

#[cfg(feature = "password")]
pub use credential::password;
pub use credential::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, DEFAULT_TOKEN_KEY_ID, ExpiringClaims, MAX_TOKEN_KEY_ID_LEN,
    MAX_TOKEN_LEEWAY_SECS, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec, SignedTokenConfigError,
    SignedTokenError, constant_time_eq, hash_opaque_token, signed_token,
};
#[cfg(feature = "identity")]
pub use identity::session;
#[cfg(all(feature = "password", feature = "runtime"))]
pub use password_service::{PasswordService, PasswordServiceError};
#[cfg(feature = "identity")]
pub(crate) use principal::is_valid_token;
pub use principal::{
    MAX_PRINCIPAL_ID_LEN, Principal, PrincipalId, PrincipalIdError, PrincipalKind, PrincipalSource,
};

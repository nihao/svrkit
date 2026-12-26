#![forbid(unsafe_code)]
//! Zero-I/O pure IAM domain primitives ([`principal`], [`credential`], `identity`, `access`,
//! `audit`) and optional runtime/storage/HTTP adapters for `svrkit`.
//!
//! All domain modules operate strictly on caller-supplied facts and explicit [`EpochMs`]
//! timestamps with zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! # Features
//! - `default = []`: exports strongly-typed actor identity/provenance ([`principal`]) and
//!   stateless HMAC-SHA256 signed token / opaque token hashing ([`credential`]).
//! - `access`: pure scope/action/delegation evaluation (`access`), task execution lease
//!   authorization (`execution`), and audit records (`audit`).
//! - `identity`: `(issuer, application, environment)` deployment binding, opaque session lifecycle
//!   evaluation, RFC 9700 refresh-token rotation (`identity` / `session`), and account lifecycle
//!   state machine (`account`).
//! - `password`: synchronous Argon2id PHC hashing/verification using caller-supplied salts and
//!   `svrkit_core::SecretString` (`password`).
//!
//! [`EpochMs`]: svrkit_core::EpochMs

#[cfg(feature = "access")]
pub mod access;
#[cfg(feature = "access")]
pub mod audit;
#[cfg(feature = "axum")]
pub mod axum;
pub mod credential;
pub mod engine;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(all(feature = "password", feature = "runtime"))]
pub mod password_service;
pub mod port;
pub mod principal;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
#[cfg(feature = "testing")]
pub mod testing;
#[cfg(feature = "tower")]
pub mod tower;

#[cfg(feature = "access")]
pub use access::execution;
#[cfg(feature = "password")]
pub use credential::password;
pub use credential::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, ExpiringClaims, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec,
    SignedTokenConfigError, SignedTokenError, constant_time_eq, hash_opaque_token, signed_token,
};
#[cfg(feature = "identity")]
pub use engine::IdentityEngine;
#[cfg(feature = "access")]
pub use engine::{AccessDecision, AccessEngine, AccessRequireError};
#[cfg(feature = "identity")]
pub use identity::{account, session};
#[cfg(all(feature = "password", feature = "runtime"))]
pub use password_service::{PasswordService, PasswordServiceError};
#[cfg(any(feature = "access", feature = "identity"))]
pub(crate) use principal::is_valid_token;
pub use principal::{
    MAX_PRINCIPAL_ID_LEN, Principal, PrincipalId, PrincipalIdError, PrincipalKind, PrincipalSource,
};
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::{SqlIamError, SqlIamPoolStore, SqlIamStore};

#![forbid(unsafe_code)]
//! Zero-I/O pure IAM protocol primitives (credentials, identity, access, audit) and optional
//! runtime/storage/HTTP adapters for `svrkit`.
//!
//! All modules under [`proto`] operate strictly on caller-supplied facts and explicit [`EpochMs`]
//! timestamps with zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! # Trusted Fact-Loading Boundary
//!
//! Every pure decision function in [`proto`] treats its inputs (`IdentityFact`,
//! `AccessSessionRecord`, [`Principal`], `PrincipalSnapshot`, `Grant`, `DelegationFact`, and OAuth
//! action ceilings) as **authoritative server-side facts** loaded or cryptographically verified by
//! the caller:
//! - Never populate these types directly from untrusted client headers, query parameters, or
//!   request payloads.
//! - The caller owns upstream credential verification (for example, cookie lookup, token
//!   signature/JWKS validation, or mTLS inspection), snapshot consistency across stores, and
//!   providing an authoritative [`EpochMs`] timestamp.
//! - [`Principal`] is intentionally non-deserializable to reinforce that authenticated actors are
//!   constructed only after upstream verification.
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

#[cfg(feature = "axum")]
pub mod axum;
pub mod engine;
pub mod port;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod proto;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(feature = "testing")]
pub mod testing;
#[cfg(feature = "tower")]
pub mod tower;

pub use proto::credential::{
    self, DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, ExpiringClaims, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec,
    SignedTokenConfigError, SignedTokenError, constant_time_eq, hash_opaque_token, signed_token,
};
pub use proto::principal::{
    self, MAX_PRINCIPAL_ID_LEN, Principal, PrincipalId, PrincipalIdError, PrincipalKind,
    PrincipalSource,
};

#[cfg(feature = "access")]
pub use proto::access::{self, execution};
#[cfg(feature = "access")]
pub use proto::audit;
#[cfg(feature = "password")]
pub use proto::credential::password;
#[cfg(feature = "identity")]
pub use proto::identity::{self, account, session};

#[cfg(any(feature = "access", feature = "identity"))]
pub(crate) use proto::principal::is_valid_token;

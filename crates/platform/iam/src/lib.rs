#![forbid(unsafe_code)]
//! Zero-I/O, zero-Tokio pure IAM decision primitives for `svrkit`.
//!
//! All modules operate strictly on caller-supplied facts and explicit `EpochMs` timestamps with
//! zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! # Trusted Fact-Loading Boundary
//!
//! Every decision function in this crate treats its inputs (`IdentityFact`, `AccessSessionRecord`,
//! [`Principal`], `PrincipalSnapshot`, `Grant`, `DelegationFact`, and OAuth action ceilings) as
//! **authoritative server-side facts** loaded or cryptographically verified by the caller:
//! - Never populate these types directly from untrusted client headers, query parameters, or
//!   request payloads.
//! - The caller owns upstream credential verification (for example, cookie lookup, token
//!   signature/JWKS validation, or mTLS inspection), snapshot consistency across stores, and
//!   providing an authoritative `EpochMs` timestamp.
//! - [`Principal`] is intentionally non-deserializable to reinforce that authenticated actors are
//!   constructed only after upstream verification.
//!
//! # Real Contracts and Caller Responsibilities
//!
//! - `identity`: fail-closed `(issuer, application, environment)` deployment-binding check and
//!   opaque session lifecycle evaluation reusing `svrkit_auth::evaluate_access_session` with
//!   monotonic revocation-watermark merging. Does not parse transport headers, verify JWT/OIDC
//!   signatures, fetch JWKS, or query databases.
//! - `access`: fail-closed exact-scope/action evaluation, non-amplifying bounded delegation
//!   intersection, and OAuth action ceilings. `Scope::Global` never implicitly matches
//!   `Scope::Resource`, and callers must expand any application-specific hierarchy or inheritance
//!   into explicit `Grant` facts before evaluation.
//! - `password`: synchronous Argon2id `v=19` PHC hashing and bounded verification using
//!   caller-supplied CSPRNG salts and `secrecy::SecretString`. Async services must offload
//!   hashing/verification to a blocking worker pool, and callers own CSPRNG salt generation,
//!   rehash-on-upgrade policy, rate limiting/lockout, and missing-account timing equalization.
//!
//! # Features
//! - `default = []`: exports strongly-typed actor identity/provenance types ([`principal`]).
//! - `access`: pure scope/action/delegation evaluation (`access` module; does not depend on
//!   `svrkit-auth`).
//! - `identity`: `(issuer, application, environment)` binding and session-lifecycle verification
//!   reusing `svrkit_auth::evaluate_access_session` (`identity` module).
//! - `password`: synchronous Argon2id PHC hashing/verification using caller-supplied salts and
//!   `secrecy::SecretString` (`password` module).

pub mod principal;

#[cfg(feature = "access")]
pub mod access;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(feature = "password")]
pub mod password;

pub use principal::{
    MAX_PRINCIPAL_ID_LEN, Principal, PrincipalId, PrincipalIdError, PrincipalKind, PrincipalSource,
};

/// Returns `true` when `value` is non-empty, has no leading/trailing whitespace, and contains no
/// Unicode control characters.
pub(crate) fn is_valid_token(value: &str) -> bool {
    !value.is_empty() && value.trim() == value && !value.chars().any(char::is_control)
}

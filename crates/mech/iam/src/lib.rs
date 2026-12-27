#![forbid(unsafe_code)]
//! Zero-I/O pure IAM domain primitives ([`principal`], [`credential`], [`audit`], `identity`,
//! `access`) and optional runtime, Tower/Axum, and PostgreSQL adapters for `svrkit`.
//!
//! All domain modules operate strictly on caller-supplied facts and explicit [`EpochMs`]
//! timestamps with zero implicit clocks, randomness, HTTP, or database coupling.
//!
//! # Features
//! - `default = []`: zero-Tokio core exporting [`principal`], [`credential`] (multi-key `kid`
//!   HMAC-SHA256 tokens and opaque token SHA-256 hashing), and [`audit`] (UUIDv7 audit events).
//! - `identity`: RFC 7519/8707 `(issuer, audience)` binding, custom claims predicate, opaque
//!   session evaluation, RFC 9700 generation-counter refresh rotation (`identity` / `session`),
//!   and account lifecycle state machine (`account`).
//! - `access`: startup-compiled `PermissionLattice` & `SodConflictMatrix`, zero-copy
//!   `&[ScopeRef]` hierarchical resource evaluation, delegation, OAuth ceiling, and execution
//!   leases (`access` / `execution`).
//! - `password`: synchronous Argon2id PHC hashing/verification with constant-time dummy-input
//!   verification (`password`).
//! - `runtime`: enables `svrkit-runtime/tokio`; paired with `password`, exports `PasswordService`.
//! - `tower`: unified static-generic `AuthenticateLayer` with `DynIdentityAuthenticator` erasure.
//! - `axum`: fail-closed `IamErrorPolicy`, extractors, unified `AuthenticateLayer` helpers, and
//!   deterministic UUIDv7 access audit helpers.
//! - `postgres`: native schema-qualified PostgreSQL tables and blanket `PgIamTxExt` over
//!   `svrkit_pg::PgTxEnv`.
//!
//! [`EpochMs`]: svrkit_core::EpochMs

#[cfg(feature = "access")]
pub mod access;
pub mod audit;
#[cfg(feature = "axum")]
pub mod axum;
pub mod credential;
#[cfg(feature = "identity")]
pub mod identity;
#[cfg(all(feature = "password", feature = "runtime"))]
pub mod password_service;
#[cfg(feature = "postgres")]
pub mod pg;
pub mod principal;
#[cfg(feature = "tower")]
pub mod tower;

#[cfg(feature = "access")]
pub use access::execution;
pub use audit::{
    AuthzAuditEvent, AuthzAuditEventId, AuthzAuditEventTag, AuthzAuditRecord, AuthzOutcome,
};
#[cfg(feature = "password")]
pub use credential::password;
pub use credential::{
    DEFAULT_MAX_TOKEN_PAYLOAD_BYTES, DEFAULT_TOKEN_KEY_ID, ExpiringClaims, MAX_TOKEN_KEY_ID_LEN,
    MAX_TOKEN_LEEWAY_SECS, MAX_TOKEN_PREFIX_LEN, SignedTokenCodec, SignedTokenConfigError,
    SignedTokenError, constant_time_eq, hash_opaque_token, signed_token,
};
#[cfg(feature = "identity")]
pub use identity::{account, session};
#[cfg(all(feature = "password", feature = "runtime"))]
pub use password_service::{PasswordService, PasswordServiceError};
#[cfg(all(feature = "postgres", feature = "tower"))]
pub use pg::PgSessionLoader;
#[cfg(feature = "postgres")]
pub use pg::{
    IAM_ACCOUNT_AUDIT_EVENTS_TABLE, IAM_ACCOUNTS_TABLE, IAM_AUTHZ_AUDIT_EVENTS_TABLE,
    IAM_EXTERNAL_IDENTITIES_TABLE, IAM_GRANTS_TABLE, IAM_PRINCIPAL_SNAPSHOTS_TABLE,
    IAM_SESSIONS_TABLE, IamPgError, LoadedAccessSession, NewPgSession, PgIamRepo, PgIamTxExt,
    RotatedPgSession, iam_migration, iam_schema_ddl,
};
#[cfg(any(feature = "access", feature = "identity"))]
pub(crate) use principal::is_valid_token;
pub use principal::{
    MAX_PRINCIPAL_ID_LEN, Principal, PrincipalId, PrincipalIdError, PrincipalKind, PrincipalSource,
};

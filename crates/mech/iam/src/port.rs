//! Storage and audit port traits for `svrkit-iam`.
//!
//! All port methods model **atomic domain operations** rather than exposing open database
//! transactions across `.await` boundaries. Implementations encapsulate transaction boundaries,
//! row-lock ordering, and commit/rollback discipline (including RFC 9700 replay revocation commits)
//! internally so callers remain cancellation-safe by construction.

#[cfg(feature = "identity")]
use core::fmt;
#[cfg(any(feature = "identity", feature = "access"))]
use core::future::Future;

use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, ErrorKind, RetryClass,
    contains_corrupt_fact,
};
use thiserror::Error;

#[cfg(feature = "identity")]
use svrkit_core::EpochMs;

#[cfg(feature = "access")]
use crate::access::{Grant, GrantSource, PrincipalSnapshot, Scope, ValidityWindow};
#[cfg(feature = "access")]
use crate::audit::AuthzAuditRecord;
#[cfg(feature = "identity")]
use crate::identity::{
    IdentityBinding, IdentityRejectReason, RefreshRotationPolicy, SessionRejectReason,
    VerifiedIdentity,
    account::{
        AccountError, AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink,
    },
};
#[cfg(any(feature = "identity", feature = "access"))]
use crate::principal::PrincipalId;
#[cfg(feature = "identity")]
use crate::principal::{PrincipalKind, PrincipalSource};

/// Maximum bounded page size permitted by [`AuditSink::list_authz_events_for_actor`].
#[cfg(feature = "access")]
pub const MAX_AUTHZ_AUDIT_LIST_LIMIT: usize = 1_000;

/// Protocol-agnostic error returned by IAM persistence and audit ports.
///
/// Error messages never expose raw credentials or token digests.
#[derive(Debug, Error)]
pub enum IamStoreError {
    /// Pure account lifecycle or standing validation failure.
    #[cfg(feature = "identity")]
    #[error("account lifecycle error: {0}")]
    Account(#[from] AccountError),

    /// Pure identity-binding or access-session evaluation failure.
    #[cfg(feature = "identity")]
    #[error("identity verification rejected: {0}")]
    Identity(#[from] IdentityRejectReason),

    /// Pure session lifecycle or refresh rotation rejection.
    #[cfg(feature = "identity")]
    #[error("session rejected: {0}")]
    Session(#[from] SessionRejectReason),

    /// Referenced IAM entity does not exist.
    #[error("IAM {entity} not found")]
    NotFound { entity: &'static str },

    /// Unique constraint conflict for an IAM entity.
    #[error("IAM {entity} already exists")]
    AlreadyExists { entity: &'static str },

    /// Caller-supplied input failed pre-persistence validation.
    #[error("invalid IAM input for field `{field}`")]
    InvalidInput { field: &'static str },

    /// Persisted record violated schema or domain integrity invariants (fail-closed).
    #[error("corrupt IAM persisted fact: {0}")]
    Corrupt(#[from] DataIntegrityError),

    /// Backing storage is temporarily unavailable (transient).
    #[error("IAM store temporarily unavailable: {message}")]
    Unavailable { message: String },

    /// Backing storage failed with a non-retryable internal error.
    #[error("IAM store internal error: {message}")]
    Internal { message: String },
}

impl IamStoreError {
    /// Constructs a transient storage availability failure.
    #[must_use]
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::Unavailable {
            message: message.into(),
        }
    }

    /// Constructs a permanent internal storage failure.
    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal {
            message: message.into(),
        }
    }
}

impl From<IamStoreError> for ApplicationError {
    fn from(err: IamStoreError) -> Self {
        match err {
            IamStoreError::InvalidInput { field } => {
                Self::bad_request("INVALID_IAM_INPUT", "Invalid IAM input")
                    .with_detail(format!("invalid field `{field}`"))
            }
            IamStoreError::NotFound { entity } => {
                Self::not_found("IAM_NOT_FOUND", format!("IAM {entity} not found"))
            }
            IamStoreError::AlreadyExists { entity } => {
                Self::conflict("IAM_ALREADY_EXISTS", format!("IAM {entity} already exists"))
            }
            #[cfg(feature = "identity")]
            IamStoreError::Account(err) => {
                Self::conflict("IAM_ACCOUNT_CONFLICT", "Account state conflict").with_source(err)
            }
            #[cfg(feature = "identity")]
            IamStoreError::Identity(err) => {
                Self::unauthenticated("IAM_IDENTITY_REJECTED", "Authentication failed")
                    .with_source(err)
            }
            #[cfg(feature = "identity")]
            IamStoreError::Session(err) => {
                Self::unauthenticated("IAM_SESSION_REJECTED", "Session invalid or expired")
                    .with_source(err)
            }
            IamStoreError::Corrupt(fact) => Self::corrupt_fact(fact),
            IamStoreError::Unavailable { .. } => Self::unavailable(
                "IAM_STORE_UNAVAILABLE",
                "Identity store temporarily unavailable",
            )
            .with_source(err),
            IamStoreError::Internal { .. } => Self::new(
                ErrorKind::Internal,
                "IAM_STORE_ERROR",
                "Identity store error",
            )
            .with_source(err),
        }
    }
}

impl ClassifyRetry for IamStoreError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Unavailable { .. } => RetryClass::Transient,
            _ => RetryClass::Permanent,
        }
    }
}

/// Parameters for creating a new opaque session via [`SessionStore::insert_session`].
///
/// Token hashes are redacted from [`fmt::Debug`] output.
#[cfg(feature = "identity")]
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    pub session_id: String,
    pub principal_id: PrincipalId,
    pub issuer: String,
    pub application: String,
    pub environment: String,
    pub auth_version: u64,
    pub access_token_hash: String,
    pub refresh_token_hash: Option<String>,
    pub issued_at: EpochMs,
    pub access_expires_at: EpochMs,
    pub refresh_expires_at: Option<EpochMs>,
    pub absolute_expires_at: Option<EpochMs>,
}

#[cfg(feature = "identity")]
impl NewSession {
    /// Borrows this session's `(issuer, application, environment)` deployment binding.
    #[must_use]
    pub fn binding(&self) -> IdentityBinding<'_> {
        IdentityBinding::new(&self.issuer, &self.application, &self.environment)
    }
}

#[cfg(feature = "identity")]
impl fmt::Debug for NewSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("session_id", &self.session_id)
            .field("principal_id", &self.principal_id)
            .field("binding", &self.binding())
            .field("auth_version", &self.auth_version)
            .field("access_token_hash", &"<redacted>")
            .field(
                "refresh_token_hash",
                &self.refresh_token_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("issued_at", &self.issued_at)
            .field("access_expires_at", &self.access_expires_at)
            .field("refresh_expires_at", &self.refresh_expires_at)
            .field("absolute_expires_at", &self.absolute_expires_at)
            .finish()
    }
}

/// Atomic RFC 9700 refresh rotation input passed to [`SessionStore::rotate_refresh_token_hash`].
///
/// Token digests are redacted from [`fmt::Debug`] output.
#[cfg(feature = "identity")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RotateRefreshCommand<'a> {
    pub presented_refresh_hash: &'a str,
    pub next_access_hash: &'a str,
    pub next_refresh_hash: &'a str,
    pub expected_binding: IdentityBinding<'a>,
    pub now: EpochMs,
    pub policy: RefreshRotationPolicy,
}

#[cfg(feature = "identity")]
impl fmt::Debug for RotateRefreshCommand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateRefreshCommand")
            .field("presented_refresh_hash", &"<redacted>")
            .field("next_access_hash", &"<redacted>")
            .field("next_refresh_hash", &"<redacted>")
            .field("expected_binding", &self.expected_binding)
            .field("now", &self.now)
            .field("policy", &self.policy)
            .finish()
    }
}

/// Atomic outcome persisted by [`SessionStore::rotate_refresh_token_hash`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshRotationOutcome {
    /// Active refresh token rotated and persisted atomically.
    Rotated {
        session_id: String,
        principal_id: PrincipalId,
        auth_version: u64,
        access_expires_at: EpochMs,
        refresh_expires_at: EpochMs,
    },
    /// RFC 9700 replay detected; the entire session family was revoked and committed before
    /// returning this outcome.
    FamilyRevoked {
        session_id: String,
        principal_id: PrincipalId,
    },
}

/// Atomic persistence port for IAM account lifecycle and external identity provider bindings.
#[cfg(feature = "identity")]
pub trait AccountStore: Send + Sync {
    /// Creates a new active account at `version = 1`, `auth_version = 1`.
    fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send;

    /// Loads an [`AccountRecord`] by [`PrincipalId`].
    fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send;

    /// Atomically updates account status with CAS `expected_version` and revokes sessions when
    /// the transition requires invalidation.
    fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send;

    /// Atomically advances `auth_version` / `revocation_watermark` and revokes active sessions.
    fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send;

    /// Atomically binds an upstream [`ExternalIdentityLink`] to an existing account.
    fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send;

    /// Resolves an [`ExternalIdentityLink`] to its bound [`AccountRecord`].
    fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send;
}

#[cfg(feature = "identity")]
impl<T: AccountStore + ?Sized> AccountStore for &T {
    fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).create_account(principal_id, kind, now)
    }

    fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send {
        (**self).load_account(principal_id)
    }

    fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).update_account_status(principal_id, expected_version, next, now)
    }

    fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).invalidate_account_credentials(principal_id, expected_version, now)
    }

    fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).bind_external_identity(principal_id, link, now)
    }

    fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send {
        (**self).resolve_external_identity(link)
    }
}

#[cfg(feature = "identity")]
impl<T: AccountStore + ?Sized> AccountStore for std::sync::Arc<T> {
    fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).create_account(principal_id, kind, now)
    }

    fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send {
        (**self).load_account(principal_id)
    }

    fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).update_account_status(principal_id, expected_version, next, now)
    }

    fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> impl Future<Output = Result<AccountTransition, IamStoreError>> + Send {
        (**self).invalidate_account_credentials(principal_id, expected_version, now)
    }

    fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).bind_external_identity(principal_id, link, now)
    }

    fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> impl Future<Output = Result<Option<AccountRecord>, IamStoreError>> + Send {
        (**self).resolve_external_identity(link)
    }
}

/// Atomic persistence port for opaque access sessions and RFC 9700 refresh token rotation.
#[cfg(feature = "identity")]
pub trait SessionStore: Send + Sync {
    /// Persists a newly issued session carrying only pre-hashed token digests.
    fn insert_session(
        &self,
        session: &NewSession,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send;

    /// Looks up `access_token_hash` and evaluates binding, account standing, `auth_version`, and
    /// session expiration at explicit `now`.
    fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> impl Future<Output = Result<VerifiedIdentity, IamStoreError>> + Send;

    /// Atomically evaluates and persists an RFC 9700 refresh-token rotation or replay revocation.
    fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, IamStoreError>> + Send;

    /// Idempotently revokes a single session by `session_id`, returning `true` when found.
    fn revoke_session(
        &self,
        session_id: &str,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<bool, IamStoreError>> + Send;

    /// Revokes all active sessions belonging to `principal_id`, returning the affected row count.
    fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<u64, IamStoreError>> + Send;
}

#[cfg(feature = "identity")]
impl<T: SessionStore + ?Sized> SessionStore for &T {
    fn insert_session(
        &self,
        session: &NewSession,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).insert_session(session)
    }

    fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> impl Future<Output = Result<VerifiedIdentity, IamStoreError>> + Send {
        (**self).verify_access_token_hash(access_token_hash, expected_binding, source, now)
    }

    fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, IamStoreError>> + Send {
        (**self).rotate_refresh_token_hash(cmd)
    }

    fn revoke_session(
        &self,
        session_id: &str,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<bool, IamStoreError>> + Send {
        (**self).revoke_session(session_id, revoked_at)
    }

    fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<u64, IamStoreError>> + Send {
        (**self).revoke_all_account_sessions(principal_id, revoked_at)
    }
}

#[cfg(feature = "identity")]
impl<T: SessionStore + ?Sized> SessionStore for std::sync::Arc<T> {
    fn insert_session(
        &self,
        session: &NewSession,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).insert_session(session)
    }

    fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> impl Future<Output = Result<VerifiedIdentity, IamStoreError>> + Send {
        (**self).verify_access_token_hash(access_token_hash, expected_binding, source, now)
    }

    fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> impl Future<Output = Result<RefreshRotationOutcome, IamStoreError>> + Send {
        (**self).rotate_refresh_token_hash(cmd)
    }

    fn revoke_session(
        &self,
        session_id: &str,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<bool, IamStoreError>> + Send {
        (**self).revoke_session(session_id, revoked_at)
    }

    fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> impl Future<Output = Result<u64, IamStoreError>> + Send {
        (**self).revoke_all_account_sessions(principal_id, revoked_at)
    }
}

/// Owned representation of [`Scope`] for [`GrantStore`] snapshots.
#[cfg(feature = "access")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnedScope {
    Global,
    Resource { kind: String, id: String },
}

#[cfg(feature = "access")]
impl OwnedScope {
    /// Borrows this owned scope as a [`Scope`].
    #[must_use]
    pub fn as_scope(&self) -> Scope<'_> {
        match self {
            Self::Global => Scope::Global,
            Self::Resource { kind, id } => Scope::Resource { kind, id },
        }
    }
}

/// Owned representation of [`GrantSource`] for [`GrantStore`] snapshots.
#[cfg(feature = "access")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnedGrantSource {
    Role(String),
    Relation(String),
}

#[cfg(feature = "access")]
impl OwnedGrantSource {
    /// Borrows this owned source as a [`GrantSource`].
    #[must_use]
    pub fn as_source(&self) -> GrantSource<'_> {
        match self {
            Self::Role(name) => GrantSource::Role(name),
            Self::Relation(name) => GrantSource::Relation(name),
        }
    }
}

/// Owned authorization grant stored and returned by [`GrantStore`].
#[cfg(feature = "access")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedGrant {
    pub source: OwnedGrantSource,
    pub scope: OwnedScope,
    pub actions: Vec<String>,
    pub revoked: bool,
    pub validity: ValidityWindow,
}

/// Owned principal authorization snapshot stored and loaded by [`GrantStore`].
#[cfg(feature = "access")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPrincipalSnapshot {
    pub principal: PrincipalId,
    pub active: bool,
    pub revoked: bool,
    pub grants: Vec<OwnedGrant>,
}

#[cfg(feature = "access")]
impl OwnedPrincipalSnapshot {
    /// Projects this owned snapshot into a borrowed [`PrincipalSnapshot`] for `f` without cloning
    /// grant strings.
    pub fn with_borrowed<R>(&self, f: impl FnOnce(PrincipalSnapshot<'_>) -> R) -> R {
        let total_actions: usize = self.grants.iter().map(|g| g.actions.len()).sum();
        let mut flat_actions: Vec<&str> = Vec::with_capacity(total_actions);
        for g in &self.grants {
            flat_actions.extend(g.actions.iter().map(String::as_str));
        }
        let mut offset = 0usize;
        let mut grants: Vec<Grant<'_>> = Vec::with_capacity(self.grants.len());
        for g in &self.grants {
            let end = offset + g.actions.len();
            let actions = flat_actions.get(offset..end).unwrap_or(&[]);
            offset = end;
            grants.push(Grant {
                source: g.source.as_source(),
                scope: g.scope.as_scope(),
                actions,
                revoked: g.revoked,
                validity: g.validity,
            });
        }
        f(PrincipalSnapshot {
            principal: &self.principal,
            active: self.active,
            revoked: self.revoked,
            grants: grants.as_slice(),
        })
    }
}

/// Persistence port for loading and updating authoritative principal authorization snapshots.
#[cfg(feature = "access")]
pub trait GrantStore: Send + Sync {
    /// Loads the authoritative [`OwnedPrincipalSnapshot`] for `principal_id`.
    fn load_principal_snapshot(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<OwnedPrincipalSnapshot>, IamStoreError>> + Send;

    /// Atomically replaces the stored snapshot for `snapshot.principal`.
    fn replace_principal_grants(
        &self,
        snapshot: OwnedPrincipalSnapshot,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send;
}

#[cfg(feature = "access")]
impl<T: GrantStore + ?Sized> GrantStore for &T {
    fn load_principal_snapshot(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<OwnedPrincipalSnapshot>, IamStoreError>> + Send {
        (**self).load_principal_snapshot(principal_id)
    }

    fn replace_principal_grants(
        &self,
        snapshot: OwnedPrincipalSnapshot,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).replace_principal_grants(snapshot)
    }
}

#[cfg(feature = "access")]
impl<T: GrantStore + ?Sized> GrantStore for std::sync::Arc<T> {
    fn load_principal_snapshot(
        &self,
        principal_id: &PrincipalId,
    ) -> impl Future<Output = Result<Option<OwnedPrincipalSnapshot>, IamStoreError>> + Send {
        (**self).load_principal_snapshot(principal_id)
    }

    fn replace_principal_grants(
        &self,
        snapshot: OwnedPrincipalSnapshot,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).replace_principal_grants(snapshot)
    }
}

/// Append-only persistence port for secret-free authorization audit records.
#[cfg(feature = "access")]
pub trait AuditSink: Send + Sync {
    /// Appends a secret-free [`AuthzAuditRecord`] keyed by unique `event_id`.
    fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send;

    /// Lists authorization audit events for `actor_id` newest-first, bounded by
    /// `1..=MAX_AUTHZ_AUDIT_LIST_LIMIT`.
    fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(String, AuthzAuditRecord)>, IamStoreError>> + Send;
}

#[cfg(feature = "access")]
impl<T: AuditSink + ?Sized> AuditSink for &T {
    fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).record_authz_event(event_id, record)
    }

    fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(String, AuthzAuditRecord)>, IamStoreError>> + Send {
        (**self).list_authz_events_for_actor(actor_id, limit)
    }
}

#[cfg(feature = "access")]
impl<T: AuditSink + ?Sized> AuditSink for std::sync::Arc<T> {
    fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> impl Future<Output = Result<(), IamStoreError>> + Send {
        (**self).record_authz_event(event_id, record)
    }

    fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<(String, AuthzAuditRecord)>, IamStoreError>> + Send {
        (**self).list_authz_events_for_actor(actor_id, limit)
    }
}

//! Runtime-agnostic IAM orchestration engines composing pure IAM decisions with
//! [`crate::port`] adapters and explicit caller-injected [`svrkit_core::Clock`]s.

#[cfg(any(feature = "access", feature = "identity"))]
use svrkit_core::Clock;

#[cfg(feature = "access")]
use crate::access::{AccessRequest, DenyReason, Scope, evaluate_access};
#[cfg(feature = "access")]
use crate::audit::AuthzAuditRecord;
#[cfg(feature = "identity")]
use crate::credential::hash_opaque_token;
#[cfg(feature = "identity")]
use crate::identity::{
    IdentityBinding, RefreshRotationPolicy, VerifiedIdentity,
    account::{AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink},
};
#[cfg(all(feature = "identity", not(feature = "access")))]
use crate::port::IamStoreError;
#[cfg(feature = "identity")]
use crate::port::{
    AccountStore, NewSession, RefreshRotationOutcome, RotateRefreshCommand, SessionStore,
};
#[cfg(feature = "access")]
use crate::port::{AuditSink, GrantStore, IamStoreError};
#[cfg(feature = "access")]
use crate::principal::Principal;
#[cfg(feature = "identity")]
use crate::principal::{PrincipalId, PrincipalKind, PrincipalSource};

/// Runtime-agnostic identity orchestration composing [`AccountStore`], [`SessionStore`], and an
/// injected [`Clock`].
#[cfg(feature = "identity")]
#[derive(Debug, Clone)]
pub struct IdentityEngine<A, S, C> {
    accounts: A,
    sessions: S,
    clock: C,
}

#[cfg(feature = "identity")]
impl<A, S, C> IdentityEngine<A, S, C> {
    /// Constructs an [`IdentityEngine`] over explicit store ports and `clock`.
    #[must_use]
    pub const fn new(accounts: A, sessions: S, clock: C) -> Self {
        Self {
            accounts,
            sessions,
            clock,
        }
    }

    /// Borrows the account store.
    #[must_use]
    pub const fn accounts(&self) -> &A {
        &self.accounts
    }

    /// Borrows the session store.
    #[must_use]
    pub const fn sessions(&self) -> &S {
        &self.sessions
    }
}

#[cfg(feature = "identity")]
impl<A, S, C> IdentityEngine<A, S, C>
where
    A: AccountStore,
    S: SessionStore,
    C: Clock,
{
    /// Creates a new active account timestamped by the injected clock.
    pub async fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
    ) -> Result<AccountTransition, IamStoreError> {
        self.accounts
            .create_account(principal_id, kind, self.clock.now_ms())
            .await
    }

    /// Loads an account snapshot by [`PrincipalId`].
    pub async fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        self.accounts.load_account(principal_id).await
    }

    /// Transitions account status with CAS versioning at the current clock timestamp.
    pub async fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
    ) -> Result<AccountTransition, IamStoreError> {
        self.accounts
            .update_account_status(principal_id, expected_version, next, self.clock.now_ms())
            .await
    }

    /// Invalidates all credentials/sessions for an account with CAS versioning.
    pub async fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
    ) -> Result<AccountTransition, IamStoreError> {
        self.accounts
            .invalidate_account_credentials(principal_id, expected_version, self.clock.now_ms())
            .await
    }

    /// Binds an external identity link to an account at the current clock timestamp.
    pub async fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
    ) -> Result<(), IamStoreError> {
        self.accounts
            .bind_external_identity(principal_id, link, self.clock.now_ms())
            .await
    }

    /// Persists a newly issued session (accepting pre-hashed digests in [`NewSession`]).
    pub async fn issue_session(&self, session: &NewSession) -> Result<(), IamStoreError> {
        self.sessions.insert_session(session).await
    }

    /// Hashes a raw opaque access token and verifies it against `expected_binding` at `clock`.
    pub async fn verify_raw_access_token(
        &self,
        raw_access_token: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
    ) -> Result<VerifiedIdentity, IamStoreError> {
        let digest = hash_opaque_token(raw_access_token);
        self.sessions
            .verify_access_token_hash(&digest, expected_binding, source, self.clock.now_ms())
            .await
    }

    /// Hashes raw refresh/next tokens and atomically applies RFC 9700 rotation at `clock`.
    pub async fn rotate_raw_refresh_token(
        &self,
        raw_presented_refresh: &str,
        raw_next_access: &str,
        raw_next_refresh: &str,
        expected_binding: IdentityBinding<'_>,
        policy: RefreshRotationPolicy,
    ) -> Result<RefreshRotationOutcome, IamStoreError> {
        let presented_hash = hash_opaque_token(raw_presented_refresh);
        let next_access_hash = hash_opaque_token(raw_next_access);
        let next_refresh_hash = hash_opaque_token(raw_next_refresh);
        let cmd = RotateRefreshCommand {
            presented_refresh_hash: &presented_hash,
            next_access_hash: &next_access_hash,
            next_refresh_hash: &next_refresh_hash,
            expected_binding,
            now: self.clock.now_ms(),
            policy,
        };
        self.sessions.rotate_refresh_token_hash(&cmd).await
    }
}

/// Result of an audited [`AccessEngine::authorize`] decision.
#[cfg(feature = "access")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessDecision {
    /// Request was authorized and audited.
    Allowed { audit_record: AuthzAuditRecord },
    /// Request was denied fail-closed and audited.
    Denied {
        reason: DenyReason,
        audit_record: AuthzAuditRecord,
    },
}

/// Protocol-agnostic error returned by [`AccessEngine::require_access`].
#[cfg(feature = "access")]
#[derive(Debug, thiserror::Error)]
pub enum AccessRequireError {
    /// Access was denied and audited.
    #[error("access denied: {reason}")]
    Denied {
        reason: DenyReason,
        audit_record: Box<AuthzAuditRecord>,
    },
    /// Backing grant or audit store failed.
    #[error(transparent)]
    Store(#[from] IamStoreError),
}

#[cfg(feature = "access")]
impl From<AccessRequireError> for svrkit_core::ApplicationError {
    fn from(err: AccessRequireError) -> Self {
        match err {
            AccessRequireError::Denied { reason, .. } => match reason {
                DenyReason::InvalidRequest => {
                    Self::bad_request(reason.reason_code(), "Invalid access request")
                }
                DenyReason::SnapshotPrincipalMismatch => {
                    Self::internal("INTERNAL_ERROR", "Internal Server Error")
                }
                DenyReason::ActorDisabled | DenyReason::ActorRevoked => {
                    Self::unauthenticated("UNAUTHENTICATED", "Authentication required")
                }
                _ => Self::forbidden("FORBIDDEN", "Access denied"),
            },
            AccessRequireError::Store(err) => Self::from(err),
        }
    }
}

/// Runtime-agnostic authorization orchestration loading grants from [`GrantStore`], evaluating
/// [`evaluate_access`] at an injected [`Clock`], and appending audit records to [`AuditSink`].
#[cfg(feature = "access")]
#[derive(Debug, Clone)]
pub struct AccessEngine<G, Au, C> {
    grants: G,
    audit: Au,
    clock: C,
}

#[cfg(feature = "access")]
impl<G, Au, C> AccessEngine<G, Au, C> {
    /// Constructs an [`AccessEngine`] over explicit store ports and `clock`.
    #[must_use]
    pub const fn new(grants: G, audit: Au, clock: C) -> Self {
        Self {
            grants,
            audit,
            clock,
        }
    }
}

#[cfg(feature = "access")]
impl<G, Au, C> AccessEngine<G, Au, C>
where
    G: GrantStore,
    Au: AuditSink,
    C: Clock,
{
    /// Loads `actor`'s snapshot, evaluates access against `(target, action)`, records an audit
    /// event under `event_id`, and returns the fail-closed [`AccessDecision`].
    pub async fn authorize(
        &self,
        event_id: &str,
        actor: &Principal,
        target: Scope<'_>,
        action: &str,
        oauth_allowed_actions: Option<&[&str]>,
        correlation_id: Option<&str>,
    ) -> Result<AccessDecision, IamStoreError> {
        let now = self.clock.now_ms();
        let loaded = self.grants.load_principal_snapshot(&actor.id).await?;
        let snapshot = loaded.unwrap_or_else(|| crate::port::OwnedPrincipalSnapshot {
            principal: actor.id.clone(),
            active: true,
            revoked: false,
            grants: Vec::new(),
        });

        let decision = snapshot.with_borrowed(|borrowed_snapshot| {
            let req = AccessRequest {
                actor,
                actor_snapshot: borrowed_snapshot,
                target,
                action,
                oauth_allowed_actions,
                delegation: None,
            };
            match evaluate_access(&req, now) {
                Ok(evidence) => {
                    let audit_record =
                        AuthzAuditRecord::from_access_allow(&evidence, now, correlation_id);
                    AccessDecision::Allowed { audit_record }
                }
                Err(reason) => {
                    let audit_record =
                        AuthzAuditRecord::from_access_deny(&req, reason, now, correlation_id);
                    AccessDecision::Denied {
                        reason,
                        audit_record,
                    }
                }
            }
        });

        let audit_record = match &decision {
            AccessDecision::Allowed { audit_record }
            | AccessDecision::Denied { audit_record, .. } => audit_record,
        };
        self.audit
            .record_authz_event(event_id, audit_record)
            .await?;
        Ok(decision)
    }

    /// Evaluates access, persists the audit event, and returns `Ok(audit_record)` on allow or
    /// `Err(AccessRequireError::Denied { .. })` on deny.
    pub async fn require_access(
        &self,
        event_id: &str,
        actor: &Principal,
        target: Scope<'_>,
        action: &str,
        oauth_allowed_actions: Option<&[&str]>,
        correlation_id: Option<&str>,
    ) -> Result<AuthzAuditRecord, AccessRequireError> {
        match self
            .authorize(
                event_id,
                actor,
                target,
                action,
                oauth_allowed_actions,
                correlation_id,
            )
            .await?
        {
            AccessDecision::Allowed { audit_record } => Ok(audit_record),
            AccessDecision::Denied {
                reason,
                audit_record,
            } => Err(AccessRequireError::Denied {
                reason,
                audit_record: Box::new(audit_record),
            }),
        }
    }
}

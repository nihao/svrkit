//! Deterministic in-memory reference implementation of all `svrkit-iam` ports.

#[cfg(any(feature = "identity", feature = "access"))]
use std::collections::BTreeMap;
#[cfg(any(feature = "identity", feature = "access"))]
use std::sync::Mutex;

#[cfg(any(feature = "identity", feature = "access"))]
use crate::is_valid_token;
#[cfg(any(feature = "identity", feature = "access"))]
use crate::port::IamStoreError;
#[cfg(feature = "identity")]
use crate::port::{
    AccountStore, NewSession, RefreshRotationOutcome, RotateRefreshCommand, SessionStore,
};
#[cfg(feature = "access")]
use crate::port::{AuditSink, GrantStore, MAX_AUTHZ_AUDIT_LIST_LIMIT, OwnedPrincipalSnapshot};
#[cfg(feature = "access")]
use crate::proto::audit::{AuthzAuditRecord, AuthzOutcome};
#[cfg(feature = "identity")]
use crate::proto::identity::{
    AccessSessionRecord, IdentityBinding, IdentityFact, IdentityRejectReason, RefreshDecision,
    RefreshSessionRecord, SessionRejectReason, VerifiedIdentity,
    account::{AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink},
    decide_refresh_rotation, evaluate_identity,
};
#[cfg(feature = "identity")]
use crate::proto::principal::{PrincipalId, PrincipalKind, PrincipalSource};
#[cfg(all(feature = "access", not(feature = "identity")))]
use crate::proto::principal::{PrincipalId, PrincipalSource};
#[cfg(feature = "identity")]
use svrkit_core::EpochMs;

#[cfg(feature = "identity")]
#[derive(Debug, Clone)]
struct StoredSession {
    session_id: String,
    principal_id: PrincipalId,
    issuer: String,
    application: String,
    environment: String,
    auth_version: u64,
    access_token_hash: String,
    current_refresh_hash: Option<String>,
    previous_refresh_hash: Option<String>,
    issued_at: EpochMs,
    access_expires_at: EpochMs,
    refresh_expires_at: Option<EpochMs>,
    absolute_expires_at: Option<EpochMs>,
    revoked: bool,
    revoked_at: Option<EpochMs>,
}

#[derive(Debug, Default)]
struct MemoryState {
    #[cfg(feature = "identity")]
    accounts: BTreeMap<String, AccountRecord>,
    #[cfg(feature = "identity")]
    external_links: BTreeMap<(String, String, String), PrincipalId>,
    #[cfg(feature = "identity")]
    sessions: BTreeMap<String, StoredSession>,
    #[cfg(feature = "access")]
    grants: BTreeMap<String, OwnedPrincipalSnapshot>,
    #[cfg(feature = "access")]
    audit_events: BTreeMap<String, AuthzAuditRecord>,
}

/// Thread-safe in-memory reference implementation of [`AccountStore`], [`SessionStore`],
/// [`GrantStore`], and [`AuditSink`].
#[derive(Debug, Default)]
pub struct MemoryIamStore {
    #[cfg(any(feature = "identity", feature = "access"))]
    state: Mutex<MemoryState>,
    #[cfg(not(any(feature = "identity", feature = "access")))]
    _state: MemoryState,
}

impl MemoryIamStore {
    /// Creates an empty [`MemoryIamStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(any(feature = "identity", feature = "access"))]
    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, MemoryState>, IamStoreError> {
        self.state
            .lock()
            .map_err(|_| IamStoreError::internal("in-memory IAM store mutex poisoned"))
    }
}

#[cfg(feature = "identity")]
fn is_valid_digest(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
}

#[cfg(feature = "identity")]
fn validate_new_session(session: &NewSession) -> Result<(), IamStoreError> {
    if !is_valid_token(&session.session_id) {
        return Err(IamStoreError::InvalidInput {
            field: "session_id",
        });
    }
    if !session.binding().is_valid() {
        return Err(IamStoreError::InvalidInput { field: "binding" });
    }
    if session.auth_version == 0 {
        return Err(IamStoreError::InvalidInput {
            field: "auth_version",
        });
    }
    if !is_valid_digest(&session.access_token_hash) {
        return Err(IamStoreError::InvalidInput {
            field: "access_token_hash",
        });
    }
    if session.access_expires_at <= session.issued_at {
        return Err(IamStoreError::InvalidInput {
            field: "access_expires_at",
        });
    }
    match (
        session.refresh_token_hash.as_deref(),
        session.refresh_expires_at,
    ) {
        (Some(hash), Some(exp)) => {
            if !is_valid_digest(hash) {
                return Err(IamStoreError::InvalidInput {
                    field: "refresh_token_hash",
                });
            }
            if exp <= session.issued_at {
                return Err(IamStoreError::InvalidInput {
                    field: "refresh_expires_at",
                });
            }
        }
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            return Err(IamStoreError::InvalidInput {
                field: "refresh_expires_at",
            });
        }
    }
    if session
        .absolute_expires_at
        .is_some_and(|abs| abs <= session.issued_at)
    {
        return Err(IamStoreError::InvalidInput {
            field: "absolute_expires_at",
        });
    }
    Ok(())
}

#[cfg(feature = "identity")]
impl AccountStore for MemoryIamStore {
    async fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut guard = self.lock_state()?;
        if guard.accounts.contains_key(principal_id.as_str()) {
            return Err(IamStoreError::AlreadyExists {
                entity: "iam_accounts",
            });
        }
        let transition = AccountRecord::create(principal_id.clone(), kind, now);
        guard
            .accounts
            .insert(principal_id.as_str().to_owned(), transition.account.clone());
        Ok(transition)
    }

    async fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let guard = self.lock_state()?;
        Ok(guard.accounts.get(principal_id.as_str()).cloned())
    }

    async fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut guard = self.lock_state()?;
        let current = guard
            .accounts
            .get(principal_id.as_str())
            .ok_or(IamStoreError::NotFound {
                entity: "iam_accounts",
            })?
            .clone();
        let transition = current.set_status(expected_version, next, now)?;
        guard
            .accounts
            .insert(principal_id.as_str().to_owned(), transition.account.clone());
        if transition.invalidate_sessions {
            for sess in guard.sessions.values_mut() {
                if &sess.principal_id == principal_id && !sess.revoked {
                    sess.revoked = true;
                    sess.revoked_at.get_or_insert(now);
                }
            }
        }
        Ok(transition)
    }

    async fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut guard = self.lock_state()?;
        let current = guard
            .accounts
            .get(principal_id.as_str())
            .ok_or(IamStoreError::NotFound {
                entity: "iam_accounts",
            })?
            .clone();
        let transition = current.invalidate_credentials(expected_version, now)?;
        guard
            .accounts
            .insert(principal_id.as_str().to_owned(), transition.account.clone());
        if transition.invalidate_sessions {
            for sess in guard.sessions.values_mut() {
                if &sess.principal_id == principal_id && !sess.revoked {
                    sess.revoked = true;
                    sess.revoked_at.get_or_insert(now);
                }
            }
        }
        Ok(transition)
    }

    async fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        _now: EpochMs,
    ) -> Result<(), IamStoreError> {
        let mut guard = self.lock_state()?;
        if !guard.accounts.contains_key(principal_id.as_str()) {
            return Err(IamStoreError::NotFound {
                entity: "iam_accounts",
            });
        }
        let key = (
            link.provider().to_owned(),
            link.tenant_or_app().to_owned(),
            link.external_subject().to_owned(),
        );
        if guard.external_links.contains_key(&key) {
            return Err(IamStoreError::AlreadyExists {
                entity: "iam_external_identities",
            });
        }
        guard.external_links.insert(key, principal_id.clone());
        Ok(())
    }

    async fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let guard = self.lock_state()?;
        let key = (
            link.provider().to_owned(),
            link.tenant_or_app().to_owned(),
            link.external_subject().to_owned(),
        );
        let Some(pid) = guard.external_links.get(&key) else {
            return Ok(None);
        };
        Ok(guard.accounts.get(pid.as_str()).cloned())
    }
}

#[cfg(feature = "identity")]
impl SessionStore for MemoryIamStore {
    async fn insert_session(&self, session: &NewSession) -> Result<(), IamStoreError> {
        validate_new_session(session)?;
        let mut guard = self.lock_state()?;
        if !guard.accounts.contains_key(session.principal_id.as_str()) {
            return Err(IamStoreError::NotFound {
                entity: "iam_accounts",
            });
        }
        if guard.sessions.contains_key(&session.session_id) {
            return Err(IamStoreError::AlreadyExists {
                entity: "iam_sessions",
            });
        }
        if guard.sessions.values().any(|s| {
            s.access_token_hash == session.access_token_hash
                || session
                    .refresh_token_hash
                    .as_deref()
                    .is_some_and(|rh| s.current_refresh_hash.as_deref() == Some(rh))
        }) {
            return Err(IamStoreError::AlreadyExists {
                entity: "iam_sessions",
            });
        }
        guard.sessions.insert(
            session.session_id.clone(),
            StoredSession {
                session_id: session.session_id.clone(),
                principal_id: session.principal_id.clone(),
                issuer: session.issuer.clone(),
                application: session.application.clone(),
                environment: session.environment.clone(),
                auth_version: session.auth_version,
                access_token_hash: session.access_token_hash.clone(),
                current_refresh_hash: session.refresh_token_hash.clone(),
                previous_refresh_hash: None,
                issued_at: session.issued_at,
                access_expires_at: session.access_expires_at,
                refresh_expires_at: session.refresh_expires_at,
                absolute_expires_at: session.absolute_expires_at,
                revoked: false,
                revoked_at: None,
            },
        );
        Ok(())
    }

    async fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, IamStoreError> {
        if !is_valid_digest(access_token_hash) {
            return Err(IamStoreError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized,
            )));
        }
        let guard = self.lock_state()?;
        let Some(sess) = guard
            .sessions
            .values()
            .find(|s| s.access_token_hash == access_token_hash)
        else {
            let fact = IdentityFact {
                session: None,
                binding: expected_binding,
                principal_kind: PrincipalKind::User,
                source,
                revocation_watermark: None,
            };
            return evaluate_identity(&fact, expected_binding, now).map_err(IamStoreError::from);
        };
        let account = guard
            .accounts
            .get(sess.principal_id.as_str())
            .ok_or_else(|| {
                svrkit_core::DataIntegrityError::new(
                    "iam_sessions",
                    "principal_id",
                    "orphaned session references missing account",
                )
            })?;
        let auth_version_revoked = sess.auth_version != account.auth_version;
        let record = AccessSessionRecord::try_new(
            sess.session_id.clone(),
            sess.principal_id.as_str(),
            sess.issued_at,
            sess.access_expires_at,
        )
        .map_err(|_| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "access_expires_at_ms",
                "stored access session violates timestamp invariants",
            )
        })?
        .with_subject_active(account.status.is_active())
        .with_revoked(sess.revoked || auth_version_revoked)
        .with_min_issued_at(account.revocation_watermark)
        .with_absolute_expires_at(sess.absolute_expires_at)
        .map_err(|_| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "absolute_expires_at_ms",
                "stored absolute_expires_at precedes issued_at",
            )
        })?;
        let fact = IdentityFact::new(
            Some(&record),
            IdentityBinding::new(&sess.issuer, &sess.application, &sess.environment),
            account.kind,
            source,
        )
        .with_revocation_watermark(account.revocation_watermark);
        evaluate_identity(&fact, expected_binding, now).map_err(IamStoreError::from)
    }

    async fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> Result<RefreshRotationOutcome, IamStoreError> {
        if !is_valid_digest(cmd.next_access_hash) {
            return Err(IamStoreError::InvalidInput {
                field: "next_access_hash",
            });
        }
        if !is_valid_digest(cmd.next_refresh_hash) {
            return Err(IamStoreError::InvalidInput {
                field: "next_refresh_hash",
            });
        }
        if !is_valid_digest(cmd.presented_refresh_hash) {
            return Err(IamStoreError::Session(SessionRejectReason::Unrecognized));
        }

        let mut guard = self.lock_state()?;
        let matched_id = guard
            .sessions
            .values()
            .find(|s| {
                s.current_refresh_hash.as_deref() == Some(cmd.presented_refresh_hash)
                    || s.previous_refresh_hash.as_deref() == Some(cmd.presented_refresh_hash)
            })
            .map(|s| s.session_id.clone());

        let Some(session_id) = matched_id else {
            return Err(IamStoreError::Session(SessionRejectReason::Unrecognized));
        };

        let sess = guard
            .sessions
            .get(&session_id)
            .ok_or(IamStoreError::Session(SessionRejectReason::Unrecognized))?
            .clone();
        let account = guard
            .accounts
            .get(sess.principal_id.as_str())
            .ok_or_else(|| {
                svrkit_core::DataIntegrityError::new(
                    "iam_sessions",
                    "principal_id",
                    "orphaned session references missing account",
                )
            })?
            .clone();

        IdentityBinding::new(&sess.issuer, &sess.application, &sess.environment)
            .verify_against(cmd.expected_binding)?;

        let current_refresh = sess.current_refresh_hash.clone().ok_or_else(|| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "current_refresh_hash",
                "matched refresh row missing current_refresh_hash",
            )
        })?;
        let refresh_expires_at = sess.refresh_expires_at.ok_or_else(|| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "refresh_expires_at_ms",
                "matched refresh row missing refresh_expires_at_ms",
            )
        })?;
        let auth_version_revoked = sess.auth_version != account.auth_version;
        let record = RefreshSessionRecord::try_new(
            sess.session_id.clone(),
            sess.principal_id.as_str(),
            current_refresh,
            sess.issued_at,
            refresh_expires_at,
        )
        .map_err(|_| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "refresh_expires_at_ms",
                "stored refresh session violates timestamp invariants",
            )
        })?
        .with_subject_active(account.status.is_active())
        .with_revoked(sess.revoked || auth_version_revoked)
        .with_previous_refresh_hash(sess.previous_refresh_hash.clone())
        .with_min_issued_at(account.revocation_watermark)
        .with_absolute_expires_at(sess.absolute_expires_at)
        .map_err(|_| {
            svrkit_core::DataIntegrityError::new(
                "iam_sessions",
                "absolute_expires_at_ms",
                "stored absolute_expires_at precedes issued_at",
            )
        })?;

        match decide_refresh_rotation(
            Some(&record),
            cmd.presented_refresh_hash,
            cmd.now,
            &cmd.policy,
        ) {
            RefreshDecision::Rotated {
                session_id,
                next_access_expires_at,
                next_refresh_expires_at,
                ..
            } => {
                if guard.sessions.values().any(|s| {
                    s.session_id != session_id
                        && (s.access_token_hash == cmd.next_access_hash
                            || s.current_refresh_hash.as_deref() == Some(cmd.next_refresh_hash))
                }) {
                    return Err(IamStoreError::AlreadyExists {
                        entity: "iam_sessions",
                    });
                }
                if let Some(target) = guard.sessions.get_mut(&session_id) {
                    target.previous_refresh_hash = target.current_refresh_hash.clone();
                    target.access_token_hash = cmd.next_access_hash.to_owned();
                    target.current_refresh_hash = Some(cmd.next_refresh_hash.to_owned());
                    target.access_expires_at = next_access_expires_at;
                    target.refresh_expires_at = Some(next_refresh_expires_at);
                }
                Ok(RefreshRotationOutcome::Rotated {
                    session_id,
                    principal_id: sess.principal_id,
                    auth_version: sess.auth_version,
                    access_expires_at: next_access_expires_at,
                    refresh_expires_at: next_refresh_expires_at,
                })
            }
            RefreshDecision::RevokeFamilyAndReject {
                session_id,
                revoked_at,
                ..
            } => {
                if let Some(target) = guard.sessions.get_mut(&session_id) {
                    target.revoked = true;
                    target.revoked_at.get_or_insert(revoked_at);
                }
                Ok(RefreshRotationOutcome::FamilyRevoked {
                    session_id,
                    principal_id: sess.principal_id,
                })
            }
            RefreshDecision::RejectUnauthorized { reason } => Err(IamStoreError::Session(reason)),
        }
    }

    async fn revoke_session(
        &self,
        session_id: &str,
        revoked_at: EpochMs,
    ) -> Result<bool, IamStoreError> {
        if !is_valid_token(session_id) {
            return Err(IamStoreError::InvalidInput {
                field: "session_id",
            });
        }
        let mut guard = self.lock_state()?;
        let Some(sess) = guard.sessions.get_mut(session_id) else {
            return Ok(false);
        };
        sess.revoked = true;
        sess.revoked_at.get_or_insert(revoked_at);
        Ok(true)
    }

    async fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> Result<u64, IamStoreError> {
        let mut guard = self.lock_state()?;
        let mut revoked_count = 0_u64;
        for sess in guard.sessions.values_mut() {
            if &sess.principal_id == principal_id && !sess.revoked {
                sess.revoked = true;
                sess.revoked_at.get_or_insert(revoked_at);
                revoked_count = revoked_count.saturating_add(1);
            }
        }
        Ok(revoked_count)
    }
}

#[cfg(feature = "access")]
impl GrantStore for MemoryIamStore {
    async fn load_principal_snapshot(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<OwnedPrincipalSnapshot>, IamStoreError> {
        let guard = self.lock_state()?;
        Ok(guard.grants.get(principal_id.as_str()).cloned())
    }

    async fn replace_principal_grants(
        &self,
        snapshot: OwnedPrincipalSnapshot,
    ) -> Result<(), IamStoreError> {
        let mut guard = self.lock_state()?;
        guard
            .grants
            .insert(snapshot.principal.as_str().to_owned(), snapshot);
        Ok(())
    }
}

#[cfg(feature = "access")]
fn validate_authz_audit_record(
    event_id: &str,
    record: &AuthzAuditRecord,
) -> Result<(), IamStoreError> {
    if !is_valid_token(event_id) {
        return Err(IamStoreError::InvalidInput { field: "event_id" });
    }
    if !is_valid_token(&record.actor_id) {
        return Err(IamStoreError::InvalidInput { field: "actor_id" });
    }
    if PrincipalSource::parse(&record.actor_source).is_none() {
        return Err(IamStoreError::InvalidInput {
            field: "actor_source",
        });
    }
    if !is_valid_token(&record.target_scope_kind) {
        return Err(IamStoreError::InvalidInput {
            field: "target_scope_kind",
        });
    }
    if record
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(IamStoreError::InvalidInput {
            field: "target_scope_id",
        });
    }
    if !is_valid_token(&record.action) {
        return Err(IamStoreError::InvalidInput { field: "action" });
    }
    for (field, value) in [
        ("delegation_id", record.delegation_id.as_deref()),
        ("delegator_id", record.delegator_id.as_deref()),
        ("execution_id", record.execution_id.as_deref()),
        ("task_name", record.task_name.as_deref()),
        ("correlation_id", record.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(IamStoreError::InvalidInput { field });
        }
    }
    if record.occurred_at.as_millis() < 0 {
        return Err(IamStoreError::InvalidInput {
            field: "occurred_at_ms",
        });
    }
    if let AuthzOutcome::Denied { reason_code } = &record.outcome
        && !is_valid_token(reason_code)
    {
        return Err(IamStoreError::InvalidInput {
            field: "deny_reason_code",
        });
    }
    Ok(())
}

#[cfg(feature = "access")]
impl AuditSink for MemoryIamStore {
    async fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), IamStoreError> {
        validate_authz_audit_record(event_id, record)?;
        let mut guard = self.lock_state()?;
        if guard.audit_events.contains_key(event_id) {
            return Err(IamStoreError::AlreadyExists {
                entity: "iam_authz_audit_events",
            });
        }
        guard
            .audit_events
            .insert(event_id.to_owned(), record.clone());
        Ok(())
    }

    async fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> Result<Vec<(String, AuthzAuditRecord)>, IamStoreError> {
        if !is_valid_token(actor_id) {
            return Err(IamStoreError::InvalidInput { field: "actor_id" });
        }
        if !(1..=MAX_AUTHZ_AUDIT_LIST_LIMIT).contains(&limit) {
            return Err(IamStoreError::InvalidInput { field: "limit" });
        }
        let guard = self.lock_state()?;
        let mut rows: Vec<(String, AuthzAuditRecord)> = guard
            .audit_events
            .iter()
            .filter(|(_, rec)| rec.actor_id == actor_id)
            .map(|(id, rec)| (id.clone(), rec.clone()))
            .collect();
        rows.sort_by(|(id_a, a), (id_b, b)| {
            b.occurred_at
                .cmp(&a.occurred_at)
                .then_with(|| id_b.cmp(id_a))
        });
        rows.truncate(limit);
        Ok(rows)
    }
}

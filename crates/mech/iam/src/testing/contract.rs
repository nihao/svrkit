//! Backend-agnostic IAM port contract verification suite.
//!
//! Every [`AccountStore`], [`SessionStore`], [`GrantStore`], and [`AuditSink`] implementation
//! (in-memory, SQLite, PostgreSQL, or custom) must satisfy these contracts without modification.

use core::fmt;

use svrkit_core::EpochMs;

#[cfg(feature = "access")]
use crate::engine::{AccessDecision, AccessEngine};
#[cfg(all(feature = "identity", not(feature = "access")))]
use crate::port::IamStoreError;
#[cfg(feature = "identity")]
use crate::port::{
    AccountStore, NewSession, RefreshRotationOutcome, RotateRefreshCommand, SessionStore,
};
#[cfg(feature = "access")]
use crate::port::{
    AuditSink, GrantStore, IamStoreError, MAX_AUTHZ_AUDIT_LIST_LIMIT, OwnedGrant, OwnedGrantSource,
    OwnedPrincipalSnapshot, OwnedScope,
};
#[cfg(feature = "access")]
use crate::proto::access::{DenyReason, GrantRejectCause, Scope, ValidityWindow};
#[cfg(feature = "access")]
use crate::proto::audit::{AuthzAuditRecord, AuthzOutcome};
#[cfg(feature = "identity")]
use crate::proto::credential::hash_opaque_token;
#[cfg(feature = "identity")]
use crate::proto::identity::{
    IdentityBinding, IdentityRejectReason, RefreshRotationPolicy, SessionRejectReason,
    account::{AccountError, AccountStatus, ExternalIdentityLink},
};
#[cfg(feature = "access")]
use crate::proto::principal::Principal;
use crate::proto::principal::{PrincipalId, PrincipalKind, PrincipalSource};

fn check(cond: bool, msg: impl Into<String>) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.into()) }
}

fn check_eq<T: PartialEq + fmt::Debug>(
    actual: &T,
    expected: &T,
    context: &str,
) -> Result<(), String> {
    if actual == expected {
        Ok(())
    } else {
        Err(format!("{context}: expected {expected:?}, got {actual:?}"))
    }
}

/// Runs the complete account lifecycle, external identity binding, opaque session verification,
/// and RFC 9700 refresh-rotation / replay-revocation contract suite.
#[cfg(feature = "identity")]
pub async fn run_identity_contract<A, S>(accounts: &A, sessions: &S) -> Result<(), String>
where
    A: AccountStore,
    S: SessionStore,
{
    let pid = PrincipalId::parse("acct-contract-1").map_err(|e| e.to_string())?;
    let binding = IdentityBinding::new("https://id.contract.test", "core-api", "prod");
    let wrong_binding = IdentityBinding::new("https://id.contract.test", "other-api", "prod");
    let t0 = EpochMs::from_millis(10_000);

    // 1. Account creation & duplicate rejection.
    let created = accounts
        .create_account(pid.clone(), PrincipalKind::User, t0)
        .await
        .map_err(|e| format!("create_account failed: {e}"))?;
    check_eq(&created.account.version, &1, "initial version")?;
    check_eq(&created.account.auth_version, &1, "initial auth_version")?;
    check_eq(
        &created.account.status,
        &AccountStatus::Active,
        "initial status",
    )?;
    let dup = accounts
        .create_account(pid.clone(), PrincipalKind::User, t0)
        .await;
    check(
        matches!(dup, Err(IamStoreError::AlreadyExists { .. })),
        format!("duplicate create_account must fail with AlreadyExists, got {dup:?}"),
    )?;

    let loaded = accounts
        .load_account(&pid)
        .await
        .map_err(|e| format!("load_account failed: {e}"))?;
    check_eq(&loaded, &Some(created.account), "load_account matches")?;

    // 2. External identity link bind, duplicate rejection, and resolution.
    let link = ExternalIdentityLink::new("oidc-provider", "tenant-a", "ext-sub-1")
        .map_err(|e| e.to_string())?;
    accounts
        .bind_external_identity(&pid, &link, t0)
        .await
        .map_err(|e| format!("bind_external_identity failed: {e}"))?;
    let dup_link = accounts.bind_external_identity(&pid, &link, t0).await;
    check(
        matches!(dup_link, Err(IamStoreError::AlreadyExists { .. })),
        format!("duplicate bind_external_identity must fail, got {dup_link:?}"),
    )?;
    let resolved = accounts
        .resolve_external_identity(&link)
        .await
        .map_err(|e| format!("resolve_external_identity failed: {e}"))?;
    check_eq(
        &resolved.map(|a| a.principal_id),
        &Some(pid.clone()),
        "resolved external identity principal",
    )?;

    // 3. Session issuance, verification, binding mismatch, expiry.
    let a1 = hash_opaque_token("contract-access-1");
    let r1 = hash_opaque_token("contract-refresh-1");
    let a2 = hash_opaque_token("contract-access-2");
    let r2 = hash_opaque_token("contract-refresh-2");
    let a3 = hash_opaque_token("contract-access-3");
    let r3 = hash_opaque_token("contract-refresh-3");

    let new_sess = NewSession {
        session_id: "sess-contract-1".to_owned(),
        principal_id: pid.clone(),
        issuer: binding.issuer.to_owned(),
        application: binding.application.to_owned(),
        environment: binding.environment.to_owned(),
        auth_version: 1,
        access_token_hash: a1.clone(),
        refresh_token_hash: Some(r1.clone()),
        issued_at: t0,
        access_expires_at: EpochMs::from_millis(60_000),
        refresh_expires_at: Some(EpochMs::from_millis(600_000)),
        absolute_expires_at: Some(EpochMs::from_millis(1_000_000)),
    };
    sessions
        .insert_session(&new_sess)
        .await
        .map_err(|e| format!("insert_session failed: {e}"))?;

    let verified = sessions
        .verify_access_token_hash(
            &a1,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(20_000),
        )
        .await
        .map_err(|e| format!("verify_access_token_hash failed: {e}"))?;
    check_eq(&verified.principal().id, &pid, "verified principal id")?;
    check_eq(&verified.session_id(), &"sess-contract-1", "verified sid")?;

    let mismatch = sessions
        .verify_access_token_hash(
            &a1,
            wrong_binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(20_000),
        )
        .await;
    check(
        matches!(
            mismatch,
            Err(IamStoreError::Identity(
                IdentityRejectReason::ApplicationMismatch
            ))
        ),
        format!("wrong binding must fail closed, got {mismatch:?}"),
    )?;

    let expired = sessions
        .verify_access_token_hash(
            &a1,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(60_000),
        )
        .await;
    check(
        matches!(
            expired,
            Err(IamStoreError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Expired
            )))
        ),
        format!("expired access token must fail closed, got {expired:?}"),
    )?;

    // 4. RFC 9700 refresh rotation + replay family revocation persistence.
    let policy = RefreshRotationPolicy::new(50_000, 500_000).map_err(|e| e.to_string())?;
    let rotated = sessions
        .rotate_refresh_token_hash(&RotateRefreshCommand {
            presented_refresh_hash: &r1,
            next_access_hash: &a2,
            next_refresh_hash: &r2,
            expected_binding: binding,
            now: EpochMs::from_millis(30_000),
            policy,
        })
        .await
        .map_err(|e| format!("legitimate rotate_refresh_token_hash failed: {e}"))?;
    check(
        matches!(
            rotated,
            RefreshRotationOutcome::Rotated {
                access_expires_at,
                refresh_expires_at,
                ..
            } if access_expires_at == EpochMs::from_millis(80_000)
                && refresh_expires_at == EpochMs::from_millis(530_000)
        ),
        format!("unexpected rotation outcome: {rotated:?}"),
    )?;

    // Replaying r1 MUST revoke the entire family and commit that revocation.
    let replay = sessions
        .rotate_refresh_token_hash(&RotateRefreshCommand {
            presented_refresh_hash: &r1,
            next_access_hash: &a3,
            next_refresh_hash: &r3,
            expected_binding: binding,
            now: EpochMs::from_millis(35_000),
            policy,
        })
        .await
        .map_err(|e| format!("replay rotate_refresh_token_hash failed: {e}"))?;
    check(
        matches!(replay, RefreshRotationOutcome::FamilyRevoked { .. }),
        format!("replayed refresh token must return FamilyRevoked, got {replay:?}"),
    )?;

    // Subsequent use of legitimate r2 and a2 MUST now fail as Revoked.
    let after_replay_access = sessions
        .verify_access_token_hash(
            &a2,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(36_000),
        )
        .await;
    check(
        matches!(
            after_replay_access,
            Err(IamStoreError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Revoked
            )))
        ),
        format!(
            "access token after family revocation must be Revoked, got {after_replay_access:?}"
        ),
    )?;
    let after_replay_refresh = sessions
        .rotate_refresh_token_hash(&RotateRefreshCommand {
            presented_refresh_hash: &r2,
            next_access_hash: &a3,
            next_refresh_hash: &r3,
            expected_binding: binding,
            now: EpochMs::from_millis(36_000),
            policy,
        })
        .await;
    check(
        matches!(
            after_replay_refresh,
            Err(IamStoreError::Session(SessionRejectReason::Revoked))
        ),
        format!(
            "current refresh token after family revocation must be Revoked, got {after_replay_refresh:?}"
        ),
    )?;

    // 5. Account CAS conflict, disable -> monotonic auth_version & watermark -> session revocation.
    let stale_cas = accounts
        .update_account_status(
            &pid,
            99,
            AccountStatus::Disabled,
            EpochMs::from_millis(40_000),
        )
        .await;
    check(
        matches!(
            stale_cas,
            Err(IamStoreError::Account(AccountError::VersionConflict {
                expected: 99,
                actual: 1
            }))
        ),
        format!("stale CAS must return VersionConflict, got {stale_cas:?}"),
    )?;

    let a4 = hash_opaque_token("contract-access-4");
    sessions
        .insert_session(&NewSession {
            session_id: "sess-contract-2".to_owned(),
            principal_id: pid.clone(),
            issuer: binding.issuer.to_owned(),
            application: binding.application.to_owned(),
            environment: binding.environment.to_owned(),
            auth_version: 1,
            access_token_hash: a4.clone(),
            refresh_token_hash: None,
            issued_at: EpochMs::from_millis(38_000),
            access_expires_at: EpochMs::from_millis(90_000),
            refresh_expires_at: None,
            absolute_expires_at: None,
        })
        .await
        .map_err(|e| format!("insert second session failed: {e}"))?;

    let disabled = accounts
        .update_account_status(
            &pid,
            1,
            AccountStatus::Disabled,
            EpochMs::from_millis(40_000),
        )
        .await
        .map_err(|e| format!("disable account failed: {e}"))?;
    check_eq(&disabled.account.version, &2, "disabled version")?;
    check_eq(&disabled.account.auth_version, &2, "disabled auth_version")?;
    check(
        disabled.invalidate_sessions,
        "disable must invalidate sessions",
    )?;

    let after_disable = sessions
        .verify_access_token_hash(
            &a4,
            binding,
            PrincipalSource::OpaqueSession,
            EpochMs::from_millis(41_000),
        )
        .await;
    check(
        matches!(
            after_disable,
            Err(IamStoreError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Revoked
            )))
        ),
        format!("session after account disable must be Revoked, got {after_disable:?}"),
    )?;

    // 6. Explicit session revocation helpers.
    let revoked_missing = sessions
        .revoke_session("sess-does-not-exist", EpochMs::from_millis(42_000))
        .await
        .map_err(|e| format!("revoke_session missing failed: {e}"))?;
    check(
        !revoked_missing,
        "revoking missing session must return false",
    )?;

    let reenabled = accounts
        .update_account_status(&pid, 2, AccountStatus::Active, EpochMs::from_millis(45_000))
        .await
        .map_err(|e| format!("reenable account failed: {e}"))?;
    check_eq(
        &reenabled.account.revocation_watermark,
        &Some(EpochMs::from_millis(40_000)),
        "reenable preserves revocation watermark",
    )?;

    let a5 = hash_opaque_token("contract-access-5");
    sessions
        .insert_session(&NewSession {
            session_id: "sess-contract-3".to_owned(),
            principal_id: pid.clone(),
            issuer: binding.issuer.to_owned(),
            application: binding.application.to_owned(),
            environment: binding.environment.to_owned(),
            auth_version: reenabled.account.auth_version,
            access_token_hash: a5.clone(),
            refresh_token_hash: None,
            issued_at: EpochMs::from_millis(46_000),
            access_expires_at: EpochMs::from_millis(120_000),
            refresh_expires_at: None,
            absolute_expires_at: None,
        })
        .await
        .map_err(|e| format!("insert third session failed: {e}"))?;

    let revoked_count = sessions
        .revoke_all_account_sessions(&pid, EpochMs::from_millis(47_000))
        .await
        .map_err(|e| format!("revoke_all_account_sessions failed: {e}"))?;
    check_eq(&revoked_count, &1, "revoke_all_account_sessions count")?;

    Ok(())
}

/// Runs the authorization audit sink contract suite (append, duplicate event rejection, bounded
/// newest-first listing, and invalid limit rejection).
#[cfg(feature = "access")]
pub async fn run_audit_contract<Au: AuditSink>(audit: &Au) -> Result<(), String> {
    let rec_old = AuthzAuditRecord {
        actor_id: "actor-audit-1".to_owned(),
        actor_source: PrincipalSource::OpaqueSession.as_str().to_owned(),
        target_scope_kind: "global".to_owned(),
        target_scope_id: None,
        action: "tenant.read".to_owned(),
        outcome: AuthzOutcome::Allowed,
        delegation_id: None,
        delegator_id: None,
        execution_id: None,
        task_name: None,
        correlation_id: Some("corr-old".to_owned()),
        oauth_constrained: false,
        occurred_at: EpochMs::from_millis(1_000),
    };
    let rec_new = AuthzAuditRecord {
        action: "tenant.delete".to_owned(),
        outcome: AuthzOutcome::Denied {
            reason_code: "NO_MATCHING_GRANT".to_owned(),
        },
        correlation_id: Some("corr-new".to_owned()),
        occurred_at: EpochMs::from_millis(2_000),
        ..rec_old.clone()
    };

    audit
        .record_authz_event("00000000-0000-0000-0000-000000000001", &rec_old)
        .await
        .map_err(|e| format!("record_authz_event old failed: {e}"))?;
    audit
        .record_authz_event("00000000-0000-0000-0000-000000000002", &rec_new)
        .await
        .map_err(|e| format!("record_authz_event new failed: {e}"))?;

    let dup = audit
        .record_authz_event("00000000-0000-0000-0000-000000000001", &rec_old)
        .await;
    check(
        matches!(dup, Err(IamStoreError::AlreadyExists { .. })),
        format!("duplicate event_id must fail with AlreadyExists, got {dup:?}"),
    )?;

    let listed = audit
        .list_authz_events_for_actor("actor-audit-1", 10)
        .await
        .map_err(|e| format!("list_authz_events_for_actor failed: {e}"))?;
    check_eq(&listed.len(), &2, "listed audit count")?;
    let first = listed
        .first()
        .ok_or_else(|| "missing first row".to_owned())?;
    let second = listed
        .get(1)
        .ok_or_else(|| "missing second row".to_owned())?;
    check_eq(&first.1, &rec_new, "newest audit row first")?;
    check_eq(&second.1, &rec_old, "older audit row second")?;

    let bad_zero = audit.list_authz_events_for_actor("actor-audit-1", 0).await;
    check(
        matches!(
            bad_zero,
            Err(IamStoreError::InvalidInput { field: "limit" })
        ),
        format!("limit 0 must fail, got {bad_zero:?}"),
    )?;
    let bad_over = audit
        .list_authz_events_for_actor("actor-audit-1", MAX_AUTHZ_AUDIT_LIST_LIMIT + 1)
        .await;
    check(
        matches!(
            bad_over,
            Err(IamStoreError::InvalidInput { field: "limit" })
        ),
        format!("over-limit must fail, got {bad_over:?}"),
    )?;

    Ok(())
}

/// Runs the [`GrantStore`] + [`AccessEngine`] allow/deny and audit recording contract suite.
#[cfg(feature = "access")]
pub async fn run_grant_contract<G, Au>(grants: &G, audit: &Au) -> Result<(), String>
where
    G: GrantStore,
    Au: AuditSink,
{
    let pid = PrincipalId::parse("actor-grant-1").map_err(|e| e.to_string())?;
    let actor = Principal::new(
        pid.clone(),
        PrincipalKind::User,
        PrincipalSource::OpaqueSession,
    );
    grants
        .replace_principal_grants(OwnedPrincipalSnapshot {
            principal: pid.clone(),
            active: true,
            revoked: false,
            grants: vec![OwnedGrant {
                source: OwnedGrantSource::Role("editor".to_owned()),
                scope: OwnedScope::Resource {
                    kind: "project".to_owned(),
                    id: "p-1".to_owned(),
                },
                actions: vec!["project.read".to_owned()],
                revoked: false,
                validity: ValidityWindow::always(),
            }],
        })
        .await
        .map_err(|e| format!("replace_principal_grants failed: {e}"))?;

    let engine = AccessEngine::new(grants, audit, || EpochMs::from_millis(5_000));
    let allow = engine
        .authorize(
            "00000000-0000-0000-0000-000000000011",
            &actor,
            Scope::resource("project", "p-1"),
            "project.read",
            None,
            Some("corr-allow"),
        )
        .await
        .map_err(|e| format!("authorize allow failed: {e}"))?;
    check(
        matches!(allow, AccessDecision::Allowed { .. }),
        format!("expected Allowed, got {allow:?}"),
    )?;

    let deny = engine
        .authorize(
            "00000000-0000-0000-0000-000000000012",
            &actor,
            Scope::resource("project", "p-1"),
            "project.delete",
            None,
            Some("corr-deny"),
        )
        .await
        .map_err(|e| format!("authorize deny failed: {e}"))?;
    check(
        matches!(
            deny,
            AccessDecision::Denied {
                reason: DenyReason::ActorGrant(GrantRejectCause::NotGranted),
                ..
            }
        ),
        format!("expected Denied(NotGranted), got {deny:?}"),
    )?;

    let events = audit
        .list_authz_events_for_actor("actor-grant-1", 10)
        .await
        .map_err(|e| format!("list grant audit events failed: {e}"))?;
    check_eq(&events.len(), &2, "grant engine recorded 2 audit events")?;

    Ok(())
}

/// Runs the complete IAM contract suite against a backend implementing all IAM ports.
#[cfg(all(feature = "identity", feature = "access"))]
pub async fn run_all<T>(store: &T) -> Result<(), String>
where
    T: AccountStore + SessionStore + GrantStore + AuditSink,
{
    run_identity_contract(store, store).await?;
    run_audit_contract(store).await?;
    run_grant_contract(store, store).await?;
    Ok(())
}

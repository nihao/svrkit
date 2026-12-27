//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for
//! `svrkit-iam`'s `PgIamTxExt` blanket extension.

#![cfg(feature = "postgres")]

use sqlx::Executor as _;
use svrkit_core::{Clock as _, EpochMs};
use svrkit_iam::access::{
    AccessRequest, GrantSource, OwnedGrant, OwnedGrantSource, OwnedPrincipalSnapshot, OwnedScope,
    PermissionLattice, ScopeRef, SodConflictMatrix, evaluate_access,
};
use svrkit_iam::account::{AccountAuditKind, AccountStatus, ExternalIdentityLink};
use svrkit_iam::audit::AuthzAuditRecord;
use svrkit_iam::credential::hash_opaque_token;
use svrkit_iam::identity::{
    IdentityBinding, OwnedIdentityBinding, RefreshRotationPolicy, encode_refresh_token,
    parse_refresh_token,
};
use svrkit_iam::{
    IamPgError, NewPgSession, PgIamTxExt as _, Principal, PrincipalId, PrincipalKind,
    PrincipalSource, iam_migration,
};
use svrkit_pg::{PgPoolConfig, PgPoolHandle, PgSchema, apply_migrations};
use svrkit_runtime::EpochClock;
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn iam_pg_tx_ext_runs_native_schema_under_catalog_only()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_iam_t_{}", suffix.get(..12).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![iam_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let pid = PrincipalId::parse("acct-pg-1")?;
        let binding = OwnedIdentityBinding::new("https://idp.example", "https://api.example");
        let expected_binding = IdentityBinding::new("https://idp.example", "https://api.example");

        // 1. Account creation + external link + UNNEST batch grants + SoD rejection.
        let mut tx = pool.begin().await?;
        let created = tx
            .iam()
            .create_account(pid.clone(), PrincipalKind::User)
            .await?;
        assert_eq!(created.account().version(), 1);

        let link = ExternalIdentityLink::new("https://idp.example", "org-1", "ext-sub-1")?;
        tx.iam().bind_external_identity(&pid, &link).await?;
        assert_eq!(
            tx.iam().resolve_external_identity(&link).await?,
            Some(pid.clone())
        );

        let sod = SodConflictMatrix::builder()
            .forbid_role_pair("creator", "approver")?
            .build();
        let toxic_snap = OwnedPrincipalSnapshot::new(
            pid.clone(),
            vec![
                OwnedGrant::try_new(
                    OwnedGrantSource::Role("creator".to_owned()),
                    OwnedScope::resource("org", "acme"),
                    vec!["doc.write".to_owned()],
                )?,
                OwnedGrant::try_new(
                    OwnedGrantSource::Role("approver".to_owned()),
                    OwnedScope::resource("org", "acme"),
                    vec!["doc.approve".to_owned()],
                )?,
            ],
        );
        assert!(matches!(
            tx.iam()
                .replace_principal_grants_checked(&toxic_snap, None, &sod)
                .await,
            Err(IamPgError::SodViolation(_))
        ));

        let valid_snap = OwnedPrincipalSnapshot::new(
            pid.clone(),
            vec![
                OwnedGrant::try_new(
                    OwnedGrantSource::Role("creator".to_owned()),
                    OwnedScope::resource("org", "acme"),
                    vec!["doc.write".to_owned()],
                )?,
                OwnedGrant::try_new(
                    OwnedGrantSource::Relation("owner".to_owned()),
                    OwnedScope::resource("project", "p-1"),
                    vec!["doc.admin".to_owned()],
                )?,
            ],
        );
        tx.iam()
            .replace_principal_grants_checked(&valid_snap, None, &sod)
            .await?;

        let loaded_snap = tx
            .iam()
            .load_principal_snapshot(&pid)
            .await?
            .ok_or("missing grant snapshot")?;
        assert_eq!(loaded_snap.grants().len(), 2);

        // Evaluate access using loaded snapshot + lattice + ancestors and persist UUIDv7 audit event.
        let lattice = PermissionLattice::builder()
            .imply_action("doc.write", "doc.read")?
            .build()?;
        let actor = Principal::new(
            pid.clone(),
            PrincipalKind::User,
            PrincipalSource::OpaqueSession,
        );
        let now = clock.now_ms();
        let org = ScopeRef::resource("org", "acme");
        let doc = ScopeRef::resource("doc", "d-1");
        let audit_record =
            loaded_snap.with_borrowed(|borrowed| -> Result<_, Box<dyn std::error::Error>> {
                let ancestors = [org, doc];
                let req = AccessRequest::new(&actor, borrowed, doc, "doc.read")
                    .with_ancestors(&ancestors)
                    .with_lattice(Some(&lattice));
                let ev = evaluate_access(&req, now)?;
                assert_eq!(ev.actor_grant().source(), GrantSource::Role("creator"));
                Ok(AuthzAuditRecord::from_access_allow(
                    &ev,
                    now,
                    Some("corr-pg"),
                ))
            })?;
        let audit_event = tx.iam().record_authz_record(audit_record).await?;
        assert_eq!(audit_event.event_id().as_uuid().get_version_num(), 7);
        assert_eq!(
            tx.iam()
                .list_authz_events(Some("acct-pg-1"), 10)
                .await?
                .len(),
            1
        );

        // 2. Session issuance + 5 refresh rotations + replay of generation 0 revokes family.
        let sid = Uuid::now_v7();
        let fam = Uuid::now_v7();
        let raw_access_0 = "acc-token-0";
        let raw_refresh_0 = encode_refresh_token(fam, 0, "ref-secret-0")?;
        let cred_0 = parse_refresh_token(&raw_refresh_0)?;
        let session = NewPgSession::try_new(
            sid,
            fam,
            pid.clone(),
            binding,
            1,
            hash_opaque_token(raw_access_0),
            now,
            now.saturating_add(60_000),
        )?
        .with_refresh(cred_0.refresh_hash(), now.saturating_add(300_000))?;
        tx.iam().issue_session(&session).await?;

        let verified = tx
            .iam()
            .verify_access_token_hash(
                &hash_opaque_token(raw_access_0),
                expected_binding,
                PrincipalSource::OpaqueSession,
            )
            .await?;
        assert_eq!(verified.principal().id(), &pid);

        let policy = RefreshRotationPolicy::new(60_000, 300_000)?;
        let mut current_cred = cred_0.clone();
        for g in 1_u64..=5 {
            let next_acc = format!("acc-token-{g}");
            let next_ref = encode_refresh_token(fam, g, &format!("ref-secret-{g}"))?;
            let next_cred = parse_refresh_token(&next_ref)?;
            let rotated = tx
                .iam()
                .rotate_refresh_token(
                    &current_cred,
                    &hash_opaque_token(&next_acc),
                    next_cred.refresh_hash(),
                    expected_binding,
                    &policy,
                )
                .await?;
            assert_eq!(rotated.generation(), g);
            current_cred = next_cred;
        }
        tx.commit().await?;

        // Replay generation 0 in a new tx -> MUST revoke family and return RefreshReplayDetected.
        let mut replay_tx = pool.begin().await?;
        let replay_res = replay_tx
            .iam()
            .rotate_refresh_token(
                &cred_0,
                &hash_opaque_token("attacker-acc"),
                &hash_opaque_token("attacker-ref"),
                expected_binding,
                &policy,
            )
            .await;
        assert!(matches!(
            replay_res,
            Err(IamPgError::RefreshReplayDetected { family_id, .. }) if family_id == fam
        ));
        replay_tx.commit().await?;

        // Subsequent attempt with legitimate generation 5 is now rejected as Revoked!
        let mut verify_tx = pool.begin().await?;
        assert!(matches!(
            verify_tx
                .iam()
                .verify_access_token_hash(
                    &hash_opaque_token("acc-token-5"),
                    expected_binding,
                    PrincipalSource::OpaqueSession,
                )
                .await,
            Err(IamPgError::Identity(_))
        ));

        // 3. Disabling account atomically bumps watermark, clears grant snapshot, and records audit event.
        let disabled = verify_tx
            .iam()
            .update_account_status(&pid, 1, AccountStatus::Disabled)
            .await?;
        assert_eq!(disabled.account().status(), AccountStatus::Disabled);
        assert!(disabled.account().revocation_watermark().is_some());

        let post_disable_snap = verify_tx
            .iam()
            .load_principal_snapshot(&pid)
            .await?
            .ok_or("snapshot header should exist")?;
        assert!(!post_disable_snap.is_active());
        assert!(post_disable_snap.is_revoked());
        assert!(post_disable_snap.grants().is_empty());

        let acct_events = verify_tx.iam().list_account_audit_events(&pid, 10).await?;
        assert_eq!(acct_events.len(), 2);
        assert_eq!(
            acct_events.first().map(|(_, e)| e.kind()),
            Some(AccountAuditKind::StatusChanged)
        );
        verify_tx.commit().await?;
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

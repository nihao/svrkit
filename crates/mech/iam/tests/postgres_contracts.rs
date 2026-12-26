#![cfg(all(feature = "postgres", feature = "identity", feature = "access"))]
#![forbid(unsafe_code)]
#![expect(clippy::indexing_slicing, reason = "test suite assertions and helpers")]
//! Conditional real PostgreSQL integration contracts for `svrkit-iam`.

use std::time::Duration;

use svrkit_postgres::sqlx::{self, Executor as _, PgPool};
use svrkit_postgres::{PgPoolConfig, connect_pool};
use tokio::sync::oneshot;
use tokio::time::timeout;
use uuid::Uuid;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

fn test_pg_url() -> String {
    let url = std::env::var("SVRKIT_TEST_PG_URL").unwrap_or_default();
    assert!(
        !url.trim().is_empty(),
        "SVRKIT_TEST_PG_URL must be set to run ignored PostgreSQL integration tests"
    );
    url
}

fn ephemeral_name(prefix: &str) -> String {
    let id = Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &id[..16])
}

async fn drop_schema_cascade(pool: &PgPool, schema: &str) {
    let sql = format!("DROP SCHEMA IF EXISTS {schema} CASCADE");
    let _ = sqlx::query(&sql).execute(pool).await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn iam_identity_sessions_rfc9700_rotation_and_authz_audit_under_hardened_pool() {
    use svrkit_core::EpochMs;
    use svrkit_iam::access::{
        AccessRequest, Grant, GrantSource, PrincipalSnapshot, Scope, ValidityWindow,
        evaluate_access,
    };
    use svrkit_iam::account::{AccountError, AccountStatus, ExternalIdentityLink};
    use svrkit_iam::audit::{AuthzAuditRecord, AuthzOutcome};
    use svrkit_iam::identity::{
        IdentityBinding, IdentityRejectReason, RefreshRotationPolicy, SessionRejectReason,
        hash_opaque_token,
    };
    use svrkit_iam::postgres::{NewPgSession, PgIamError, PgIamStore, PgRefreshOutcome};
    use svrkit_iam::{Principal, PrincipalId, PrincipalKind, PrincipalSource};

    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let pool = connect_pool(&url, &PgPoolConfig::hardened(4))
            .await
            .expect("connect hardened pool");
        let schema = ephemeral_name("svrkit_test_iam");

        let result = async {
            pool.execute(format!("CREATE SCHEMA {schema}").as_str())
                .await
                .expect("create schema");

            let store = PgIamStore::new(&schema).expect("valid iam store");
            pool.execute(store.identity_schema_ddl().as_str())
                .await
                .expect("create identity schema under search_path = pg_catalog");
            pool.execute(store.authz_audit_schema_ddl().as_str())
                .await
                .expect("create authz audit schema under search_path = pg_catalog");

            // 1. Account create, duplicate rejection, load, CAS mismatch, disable, reactivate, invalidate.
            let pid = PrincipalId::parse("acct-pg-001").expect("valid principal id");
            let mut tx = pool.begin().await.expect("begin create account");
            let created = store
                .create_account(
                    &mut tx,
                    pid.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(1_000),
                )
                .await
                .expect("create account");
            assert_eq!(created.account.version, 1);
            assert_eq!(created.account.auth_version, 1);
            tx.commit().await.expect("commit create account");

            let mut dup_tx = pool.begin().await.expect("begin dup account");
            let dup_err = store
                .create_account(
                    &mut dup_tx,
                    pid.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(1_100),
                )
                .await
                .expect_err("duplicate account must fail");
            assert!(matches!(
                dup_err,
                PgIamError::AlreadyExists { entity: "account" }
            ));
            dup_tx.rollback().await.expect("rollback dup account");

            let loaded = store
                .load_account(&pool, &pid)
                .await
                .expect("load account")
                .expect("account must exist");
            assert_eq!(loaded, created.account);

            // 2. External identity bind, duplicate check, and resolve.
            let link = ExternalIdentityLink::new("https://idp.example", "app-prod", "ext-sub-1")
                .expect("valid external link");
            let missing_link =
                ExternalIdentityLink::new("https://idp.example", "app-prod", "ext-sub-none")
                    .expect("valid missing link");
            let mut ext_tx = pool.begin().await.expect("begin bind ext");
            store
                .bind_external_identity(&mut ext_tx, &link, &pid, EpochMs::from_millis(1_200))
                .await
                .expect("bind external identity");
            ext_tx.commit().await.expect("commit bind ext");

            let mut dup_ext_tx = pool.begin().await.expect("begin dup ext");
            let dup_ext = store
                .bind_external_identity(&mut dup_ext_tx, &link, &pid, EpochMs::from_millis(1_300))
                .await
                .expect_err("duplicate external link must fail");
            assert!(matches!(
                dup_ext,
                PgIamError::AlreadyExists {
                    entity: "external_identity"
                }
            ));
            dup_ext_tx.rollback().await.expect("rollback dup ext");

            assert_eq!(
                store
                    .resolve_external_identity(&pool, &link)
                    .await
                    .expect("resolve bound link"),
                Some(pid.clone())
            );
            assert_eq!(
                store
                    .resolve_external_identity(&pool, &missing_link)
                    .await
                    .expect("resolve unbound link"),
                None
            );

            // 3. Session insert & access verification (including binding & expiry checks).
            let binding = IdentityBinding::new("https://id.example", "core-api", "prod");
            let wrong_binding = IdentityBinding::new("https://id.example", "core-api", "staging");
            let a1 = hash_opaque_token("raw-access-v1");
            let r1 = hash_opaque_token("raw-refresh-v1");

            let mut sess_tx = pool.begin().await.expect("begin insert session");
            store
                .insert_session(
                    &mut sess_tx,
                    &NewPgSession {
                        session_id: "sess-pg-1",
                        principal_id: &pid,
                        binding,
                        auth_version: 1,
                        access_token_hash: &a1,
                        refresh_token_hash: Some(&r1),
                        issued_at: EpochMs::from_millis(2_000),
                        access_expires_at: EpochMs::from_millis(12_000),
                        refresh_expires_at: Some(EpochMs::from_millis(62_000)),
                        absolute_expires_at: Some(EpochMs::from_millis(100_000)),
                    },
                )
                .await
                .expect("insert session");
            sess_tx.commit().await.expect("commit insert session");

            let verified = store
                .verify_access_token_hash(
                    &pool,
                    &a1,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(5_000),
                )
                .await
                .expect("verify active access token");
            assert_eq!(verified.principal().id, pid);
            assert_eq!(verified.principal().kind, PrincipalKind::User);
            assert_eq!(verified.session_id(), "sess-pg-1");

            let env_err = store
                .verify_access_token_hash(
                    &pool,
                    &a1,
                    wrong_binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(5_000),
                )
                .await
                .expect_err("wrong environment must fail");
            assert!(matches!(
                env_err,
                PgIamError::Identity(IdentityRejectReason::EnvironmentMismatch)
            ));

            // 4. RFC 9700 refresh rotation + replay FamilyRevoked persistence.
            let policy = RefreshRotationPolicy::new(10_000, 60_000).expect("valid policy");
            let a2 = hash_opaque_token("raw-access-v2");
            let r2 = hash_opaque_token("raw-refresh-v2");
            let a3 = hash_opaque_token("raw-access-v3");
            let r3 = hash_opaque_token("raw-refresh-v3");

            let mut rot_tx = pool.begin().await.expect("begin refresh rotation");
            let rotated = store
                .rotate_refresh_token_hash(
                    &mut rot_tx,
                    &r1,
                    &a2,
                    &r2,
                    binding,
                    policy,
                    EpochMs::from_millis(6_000),
                )
                .await
                .expect("rotate r1 -> r2");
            assert_eq!(
                rotated,
                PgRefreshOutcome::Rotated {
                    session_id: "sess-pg-1".to_owned(),
                    principal_id: pid.clone(),
                    principal_kind: PrincipalKind::User,
                    access_expires_at: EpochMs::from_millis(16_000),
                    refresh_expires_at: EpochMs::from_millis(66_000),
                }
            );
            rot_tx.commit().await.expect("commit rotation");

            // Old access hash is no longer valid; new access hash verifies.
            assert!(matches!(
                store
                    .verify_access_token_hash(
                        &pool,
                        &a1,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(7_000),
                    )
                    .await,
                Err(PgIamError::Identity(IdentityRejectReason::Session(
                    SessionRejectReason::Unrecognized
                )))
            ));
            assert!(
                store
                    .verify_access_token_hash(
                        &pool,
                        &a2,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(7_000),
                    )
                    .await
                    .is_ok()
            );

            // Replaying r1 revokes the entire session family and MUST persist on commit.
            let mut replay_tx = pool.begin().await.expect("begin replay tx");
            let replay_outcome = store
                .rotate_refresh_token_hash(
                    &mut replay_tx,
                    &r1,
                    &a3,
                    &r3,
                    binding,
                    policy,
                    EpochMs::from_millis(8_000),
                )
                .await
                .expect("replay detection returns FamilyRevoked");
            assert_eq!(
                replay_outcome,
                PgRefreshOutcome::FamilyRevoked {
                    session_id: "sess-pg-1".to_owned(),
                    principal_id: pid.clone(),
                    revoked_at: EpochMs::from_millis(8_000),
                    reason: SessionRejectReason::ReplayDetected,
                }
            );
            replay_tx.commit().await.expect("commit replay revocation");

            // Both legitimate r2 and a2 are now rejected as Revoked.
            let mut after_replay_tx = pool.begin().await.expect("begin post-replay tx");
            let r2_err = store
                .rotate_refresh_token_hash(
                    &mut after_replay_tx,
                    &r2,
                    &a3,
                    &r3,
                    binding,
                    policy,
                    EpochMs::from_millis(8_500),
                )
                .await
                .expect_err("r2 must be revoked after replay");
            assert!(matches!(
                r2_err,
                PgIamError::Session(SessionRejectReason::Revoked)
            ));
            after_replay_tx
                .rollback()
                .await
                .expect("rollback post-replay tx");

            assert!(matches!(
                store
                    .verify_access_token_hash(
                        &pool,
                        &a2,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(8_500),
                    )
                    .await,
                Err(PgIamError::Identity(IdentityRejectReason::Session(
                    SessionRejectReason::Revoked
                )))
            ));

            // 5. Account CAS mismatch, disable (revokes new session), reactivate, and invalidate.
            let a_fresh = hash_opaque_token("raw-access-fresh");
            let mut s2_tx = pool.begin().await.expect("begin second session");
            store
                .insert_session(
                    &mut s2_tx,
                    &NewPgSession {
                        session_id: "sess-pg-2",
                        principal_id: &pid,
                        binding,
                        auth_version: 1,
                        access_token_hash: &a_fresh,
                        refresh_token_hash: None,
                        issued_at: EpochMs::from_millis(9_000),
                        access_expires_at: EpochMs::from_millis(30_000),
                        refresh_expires_at: None,
                        absolute_expires_at: None,
                    },
                )
                .await
                .expect("insert second session");
            s2_tx.commit().await.expect("commit second session");

            let mut cas_tx = pool.begin().await.expect("begin cas mismatch tx");
            let cas_err = store
                .update_account_status(
                    &mut cas_tx,
                    &pid,
                    99,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(10_000),
                )
                .await
                .expect_err("wrong expected_version must fail");
            assert!(matches!(
                cas_err,
                PgIamError::Account(AccountError::VersionConflict {
                    expected: 99,
                    actual: 1
                })
            ));
            cas_tx.rollback().await.expect("rollback cas mismatch tx");

            let mut disable_tx = pool.begin().await.expect("begin disable tx");
            let disabled = store
                .update_account_status(
                    &mut disable_tx,
                    &pid,
                    1,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(10_000),
                )
                .await
                .expect("disable account");
            assert!(disabled.invalidate_sessions);
            assert_eq!(disabled.account.version, 2);
            assert_eq!(disabled.account.auth_version, 2);
            disable_tx.commit().await.expect("commit disable tx");

            // Inserting a session while account is Disabled MUST be rejected inside tx!
            let a_disabled = hash_opaque_token("raw-access-while-disabled");
            let mut disabled_sess_tx = pool.begin().await.expect("begin disabled session tx");
            let disabled_insert_err = store
                .insert_session(
                    &mut disabled_sess_tx,
                    &NewPgSession {
                        session_id: "sess-pg-disabled",
                        principal_id: &pid,
                        binding,
                        auth_version: 2,
                        access_token_hash: &a_disabled,
                        refresh_token_hash: None,
                        issued_at: EpochMs::from_millis(10_200),
                        access_expires_at: EpochMs::from_millis(40_000),
                        refresh_expires_at: None,
                        absolute_expires_at: None,
                    },
                )
                .await
                .expect_err("disabled account must not be issued a new session");
            assert!(matches!(
                disabled_insert_err,
                PgIamError::Account(AccountError::AccountInactive {
                    status: AccountStatus::Disabled
                })
            ));
            disabled_sess_tx
                .rollback()
                .await
                .expect("rollback disabled session tx");

            assert!(matches!(
                store
                    .verify_access_token_hash(
                        &pool,
                        &a_fresh,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(10_500),
                    )
                    .await,
                Err(PgIamError::Identity(IdentityRejectReason::Session(
                    SessionRejectReason::Revoked
                )))
            ));

            let mut reactivate_tx = pool.begin().await.expect("begin reactivate tx");
            let reactivated = store
                .update_account_status(
                    &mut reactivate_tx,
                    &pid,
                    2,
                    AccountStatus::Active,
                    EpochMs::from_millis(11_000),
                )
                .await
                .expect("reactivate account");
            assert!(!reactivated.invalidate_sessions);
            assert_eq!(reactivated.account.version, 3);
            assert_eq!(reactivated.account.auth_version, 2);
            reactivate_tx.commit().await.expect("commit reactivate tx");

            let a_v2 = hash_opaque_token("raw-access-auth-v2");
            // Stale auth_version (1 != current 2) must be rejected by insert_session.
            let mut stale_sess_tx = pool.begin().await.expect("begin stale auth_version tx");
            let stale_insert_err = store
                .insert_session(
                    &mut stale_sess_tx,
                    &NewPgSession {
                        session_id: "sess-pg-stale-v1",
                        principal_id: &pid,
                        binding,
                        auth_version: 1,
                        access_token_hash: &a_v2,
                        refresh_token_hash: None,
                        issued_at: EpochMs::from_millis(11_500),
                        access_expires_at: EpochMs::from_millis(40_000),
                        refresh_expires_at: None,
                        absolute_expires_at: None,
                    },
                )
                .await
                .expect_err("stale auth_version must fail insert_session");
            assert!(matches!(
                stale_insert_err,
                PgIamError::Account(AccountError::AuthVersionMismatch {
                    expected: 2,
                    presented: 1
                })
            ));
            stale_sess_tx
                .rollback()
                .await
                .expect("rollback stale auth_version tx");

            let mut s3_tx = pool.begin().await.expect("begin v2 session");
            store
                .insert_session(
                    &mut s3_tx,
                    &NewPgSession {
                        session_id: "sess-pg-3",
                        principal_id: &pid,
                        binding,
                        auth_version: 2,
                        access_token_hash: &a_v2,
                        refresh_token_hash: None,
                        issued_at: EpochMs::from_millis(11_500),
                        access_expires_at: EpochMs::from_millis(40_000),
                        refresh_expires_at: None,
                        absolute_expires_at: None,
                    },
                )
                .await
                .expect("insert v2 session");
            s3_tx.commit().await.expect("commit v2 session");

            // Concurrent disable vs refresh-rotation serialization & deadlock freedom:
            // Create a dedicated account with two sessions, hold account FOR UPDATE while a
            // concurrent refresh rotation attempts to lock accounts FOR SHARE -> sessions FOR UPDATE.
            let race_pid = PrincipalId::parse("acct-pg-race").expect("valid race id");
            let race_a1 = hash_opaque_token("race-access-1");
            let race_r1 = hash_opaque_token("race-refresh-1");
            let race_a2 = hash_opaque_token("race-access-2");
            let race_r2 = hash_opaque_token("race-refresh-2");
            let race_a_other = hash_opaque_token("race-access-other");
            let mut race_seed = pool.begin().await.expect("begin race seed");
            store
                .create_account(
                    &mut race_seed,
                    race_pid.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(11_000),
                )
                .await
                .expect("create race account");
            store
                .insert_session(
                    &mut race_seed,
                    &NewPgSession {
                        session_id: "sess-race-b",
                        principal_id: &race_pid,
                        binding,
                        auth_version: 1,
                        access_token_hash: &race_a1,
                        refresh_token_hash: Some(&race_r1),
                        issued_at: EpochMs::from_millis(11_100),
                        access_expires_at: EpochMs::from_millis(50_000),
                        refresh_expires_at: Some(EpochMs::from_millis(90_000)),
                        absolute_expires_at: Some(EpochMs::from_millis(120_000)),
                    },
                )
                .await
                .expect("insert race session b");
            store
                .insert_session(
                    &mut race_seed,
                    &NewPgSession {
                        session_id: "sess-race-a",
                        principal_id: &race_pid,
                        binding,
                        auth_version: 1,
                        access_token_hash: &race_a_other,
                        refresh_token_hash: None,
                        issued_at: EpochMs::from_millis(11_100),
                        access_expires_at: EpochMs::from_millis(50_000),
                        refresh_expires_at: None,
                        absolute_expires_at: None,
                    },
                )
                .await
                .expect("insert race session a");
            race_seed.commit().await.expect("commit race seed");

            let (disabler_locked_tx, disabler_locked_rx) = oneshot::channel::<()>();
            let (allow_disable_commit_tx, allow_disable_commit_rx) = oneshot::channel::<()>();
            let disabler_pool = pool.clone();
            let disabler_store = store.clone();
            let disabler_pid = race_pid.clone();
            let disabler = tokio::spawn(async move {
                let mut tx = disabler_pool.begin().await.expect("disabler begin");
                let res = disabler_store
                    .update_account_status(
                        &mut tx,
                        &disabler_pid,
                        1,
                        AccountStatus::Disabled,
                        EpochMs::from_millis(11_500),
                    )
                    .await
                    .expect("disable race account");
                assert!(res.invalidate_sessions);
                let _ = disabler_locked_tx.send(());
                let _ = timeout(STEP_TIMEOUT, allow_disable_commit_rx)
                    .await
                    .expect("disabler wait");
                tx.commit().await.expect("disabler commit");
            });

            timeout(STEP_TIMEOUT, disabler_locked_rx)
                .await
                .expect("wait disabler lock")
                .expect("disabler locked");

            let rotator_pool = pool.clone();
            let rotator_store = store.clone();
            let r1_c = race_r1.clone();
            let a2_c = race_a2.clone();
            let r2_c = race_r2.clone();
            let rotator = tokio::spawn(async move {
                let mut tx = rotator_pool.begin().await.expect("rotator begin");
                let outcome = rotator_store
                    .rotate_refresh_token_hash(
                        &mut tx,
                        &r1_c,
                        &a2_c,
                        &r2_c,
                        binding,
                        policy,
                        EpochMs::from_millis(11_600),
                    )
                    .await;
                let _ = tx.rollback().await;
                outcome
            });

            // Release disabler so rotator wakes up under canonical `accounts -> sessions` lock order
            // and observes the committed Disabled/Revoked state without issuing a new token.
            let _ = allow_disable_commit_tx.send(());
            timeout(STEP_TIMEOUT, disabler)
                .await
                .expect("disabler join")
                .expect("disabler task");
            let rotator_res = timeout(STEP_TIMEOUT, rotator)
                .await
                .expect("rotator join")
                .expect("rotator task");
            assert!(
                matches!(
                    rotator_res,
                    Err(PgIamError::Session(
                        SessionRejectReason::Revoked | SessionRejectReason::SubjectDisabled
                    ))
                ),
                "concurrent rotation against disabled account must be rejected, got {rotator_res:?}"
            );

            let mut inv_tx = pool.begin().await.expect("begin invalidate tx");
            let invalidated = store
                .invalidate_account_credentials(&mut inv_tx, &pid, 3, EpochMs::from_millis(12_000))
                .await
                .expect("invalidate credentials");
            assert_eq!(invalidated.account.version, 4);
            assert_eq!(invalidated.account.auth_version, 3);
            inv_tx.commit().await.expect("commit invalidate tx");

            assert!(matches!(
                store
                    .verify_access_token_hash(
                        &pool,
                        &a_v2,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(12_500),
                    )
                    .await,
                Err(PgIamError::Identity(IdentityRejectReason::Session(
                    SessionRejectReason::Revoked
                )))
            ));

            // 6. Authz audit persistence roundtrip for both allow & deny records.
            let actor = Principal::new(
                pid.clone(),
                PrincipalKind::User,
                PrincipalSource::OpaqueSession,
            );
            let grants = [Grant::try_new(
                GrantSource::Role("editor"),
                Scope::resource("doc", "doc-1"),
                &["doc.read"],
            )
            .expect("valid grant")
            .with_validity(ValidityWindow::always())];
            let allow_req = AccessRequest::new(
                &actor,
                PrincipalSnapshot::new(&actor.id, &grants),
                Scope::resource("doc", "doc-1"),
                "doc.read",
            );
            let allow_ev =
                evaluate_access(&allow_req, EpochMs::from_millis(20_000)).expect("allowed");
            let allow_rec = AuthzAuditRecord::from_access_allow(
                &allow_ev,
                EpochMs::from_millis(20_000),
                Some("corr-allow"),
            );

            let mut deny_req = allow_req;
            deny_req.action = "doc.delete";
            let deny_reason =
                evaluate_access(&deny_req, EpochMs::from_millis(21_000)).expect_err("denied");
            let deny_rec = AuthzAuditRecord::from_access_deny(
                &deny_req,
                deny_reason,
                EpochMs::from_millis(21_000),
                Some("corr-deny"),
            );

            let allow_id = Uuid::new_v4();
            let deny_id = Uuid::new_v4();
            store
                .insert_authz_audit_event(&pool, allow_id, &allow_rec)
                .await
                .expect("insert allow audit event");
            store
                .insert_authz_audit_event(&pool, deny_id, &deny_rec)
                .await
                .expect("insert deny audit event");

            let events = store
                .list_authz_audit_events_for_actor(&pool, pid.as_str(), 10)
                .await
                .expect("list audit events");
            assert_eq!(events.len(), 2);
            assert_eq!(events[0], (deny_id, deny_rec));
            assert_eq!(events[1], (allow_id, allow_rec));
            assert!(matches!(events[0].1.outcome, AuthzOutcome::Denied { .. }));
            assert_eq!(events[1].1.outcome, AuthzOutcome::Allowed);
        };

        result.await;

        drop_schema_cascade(&pool, &schema).await;
        pool.close().await;
    })
    .await
    .expect("iam_identity_sessions_rfc9700_rotation_and_authz_audit_under_hardened_pool timed out");
}

#[cfg(feature = "testing")]
#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_pool_store_passes_shared_iam_identity_and_audit_contracts() {
    use svrkit_iam::postgres::{PgIamPoolStore, PgIamStore};
    use svrkit_iam::testing::contract::{run_audit_contract, run_identity_contract};

    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let pool = connect_pool(&url, &PgPoolConfig::hardened(4))
            .await
            .expect("connect hardened pool");
        let schema = ephemeral_name("svrkit_test_iam_port");

        let result = async {
            pool.execute(format!("CREATE SCHEMA {schema}").as_str())
                .await
                .expect("create schema");

            let raw_store = PgIamStore::new(&schema).expect("valid iam store");
            pool.execute(raw_store.identity_schema_ddl().as_str())
                .await
                .expect("apply identity ddl");
            pool.execute(raw_store.authz_audit_schema_ddl().as_str())
                .await
                .expect("apply audit ddl");

            let store = PgIamPoolStore::new(pool.clone(), raw_store);
            run_identity_contract(&store, &store)
                .await
                .expect("postgres store must pass shared identity contract");
            run_audit_contract(&store)
                .await
                .expect("postgres store must pass shared audit contract");
        };

        result.await;

        drop_schema_cascade(&pool, &schema).await;
        pool.close().await;
    })
    .await
    .expect("pg_pool_store_passes_shared_iam_identity_and_audit_contracts timed out");
}

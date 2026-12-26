#![cfg(all(feature = "sqlite", any(feature = "identity", feature = "access")))]
#![forbid(unsafe_code)]
#![expect(clippy::expect_used, reason = "test suite assertions and helpers")]

#[cfg(feature = "identity")]
mod identity_sql_tests {
    use svrkit_core::EpochMs;
    use svrkit_db::{Db, DbQuery, SqlitePoolConfig};
    use svrkit_iam::account::AccountStatus;
    use svrkit_iam::identity::{IdentityBinding, hash_opaque_token};
    use svrkit_iam::port::{AccountStore as _, IamStoreError, NewSession, SessionStore as _};
    use svrkit_iam::principal::{PrincipalId, PrincipalKind, PrincipalSource};
    use svrkit_iam::sql::{SqlIamError, SqlIamPoolStore, SqlIamStore};

    fn pid(raw: &str) -> PrincipalId {
        PrincipalId::parse(raw).expect("valid principal id")
    }

    fn prod_binding() -> IdentityBinding<'static> {
        IdentityBinding::new("https://id.example", "core-service", "prod")
    }

    #[tokio::test]
    async fn identity_migration_is_idempotent() {
        let db = Db::open_in_memory().await.expect("open db");
        let iam = SqlIamStore::new();
        db.migrate(&[iam.identity_migration(1)])
            .await
            .expect("migrate 1");
        db.migrate(&[iam.identity_migration(1)])
            .await
            .expect("migrate idempotent");
        db.close().await;
    }

    #[tokio::test]
    async fn single_db_tx_rolls_back_account_on_drop() {
        let db = Db::open_in_memory().await.expect("open db");
        let iam = SqlIamStore::new();
        db.migrate(&[iam.identity_migration(1)])
            .await
            .expect("migrate");

        let p = pid("u-rollback-1");
        {
            let mut tx = db.begin().await.expect("begin");
            iam.create_account(
                &mut tx,
                p.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(100),
            )
            .await
            .expect("create account in tx");
            // Drop without commit -> rollback.
        }

        let pool = SqlIamPoolStore::new(db.clone());
        assert!(
            pool.load_account(&p)
                .await
                .expect("load after rollback")
                .is_none()
        );
        db.close().await;
    }

    #[tokio::test]
    async fn corrupt_session_row_fails_closed_as_corrupt_fact() {
        let db = Db::open_in_memory().await.expect("open db");
        let iam = SqlIamStore::new();
        db.migrate(&[iam.identity_migration(1)])
            .await
            .expect("migrate");

        let pool = SqlIamPoolStore::new(db.clone());
        pool.create_account(
            pid("u-corrupt-2"),
            PrincipalKind::User,
            EpochMs::from_millis(100),
        )
        .await
        .expect("create account 2");
        let token_hash = hash_opaque_token("raw-tok-corrupt");
        pool.insert_session(&NewSession {
            session_id: "sess-corrupt".to_owned(),
            principal_id: pid("u-corrupt-2"),
            issuer: "https://id.example".to_owned(),
            application: "core-service".to_owned(),
            environment: "prod".to_owned(),
            auth_version: 1,
            access_token_hash: token_hash.clone(),
            refresh_token_hash: None,
            issued_at: EpochMs::from_millis(1_000),
            access_expires_at: EpochMs::from_millis(2_000),
            refresh_expires_at: None,
            absolute_expires_at: None,
        })
        .await
        .expect("insert session");

        // Corrupt the session's access_expires_at_ms to be before issued_at_ms (violates >= invariant).
        {
            let mut tx = db.begin().await.expect("begin");
            tx.execute(
                DbQuery::new(
                    "UPDATE iam_sessions SET access_expires_at_ms = issued_at_ms - 1 WHERE session_id = $1",
                )
                .bind("sess-corrupt"),
            )
            .await
            .expect("corrupt session");
            tx.commit().await.expect("commit");
        }

        let err = pool
            .verify_access_token_hash(
                &token_hash,
                prod_binding(),
                PrincipalSource::OpaqueSession,
                EpochMs::from_millis(1_500),
            )
            .await
            .expect_err("corrupt session must fail closed");
        assert!(matches!(err, IamStoreError::Corrupt(_)), "got {err:?}");
        db.close().await;
    }

    #[tokio::test]
    async fn wal_file_persists_account_status_across_reopen() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("iam-wal.db");
        let iam = SqlIamStore::new();
        let p = pid("u-wal-1");

        {
            let db = Db::open_sqlite_file(&path, SqlitePoolConfig::new().with_read_pool_size(2))
                .await
                .expect("open wal");
            db.migrate(&[iam.identity_migration(1)])
                .await
                .expect("migrate");
            let pool = SqlIamPoolStore::new(db.clone());
            let created = pool
                .create_account(p.clone(), PrincipalKind::User, EpochMs::from_millis(500))
                .await
                .expect("create");
            pool.update_account_status(
                &p,
                created.account.version,
                AccountStatus::Disabled,
                EpochMs::from_millis(600),
            )
            .await
            .expect("disable");
            db.close().await;
        }

        let db2 = Db::open_sqlite_file(&path, SqlitePoolConfig::new().with_read_pool_size(2))
            .await
            .expect("reopen wal");
        let pool2 = SqlIamPoolStore::new(db2.clone());
        let loaded = pool2
            .load_account(&p)
            .await
            .expect("load")
            .expect("account persisted");
        assert_eq!(loaded.status, AccountStatus::Disabled);
        assert_eq!(loaded.version, 2);
        let _ = SqlIamError::Corrupt(svrkit_core::DataIntegrityError::new(
            "iam_accounts",
            "status",
            "check type re-export",
        ));
        db2.close().await;
    }
}

#[cfg(feature = "access")]
mod access_audit_sql_tests {
    use svrkit_core::EpochMs;
    use svrkit_db::{Db, DbQuery};
    use svrkit_iam::audit::{AuthzAuditRecord, AuthzOutcome};
    use svrkit_iam::port::{AuditSink as _, IamStoreError};
    use svrkit_iam::sql::{SqlIamPoolStore, SqlIamStore};

    #[tokio::test]
    async fn authz_audit_migration_ordering_and_corrupt_row_detection() {
        let db = Db::open_in_memory().await.expect("open db");
        let iam = SqlIamStore::new();
        db.migrate(&[iam.authz_audit_migration(1)])
            .await
            .expect("migrate");

        let pool = SqlIamPoolStore::new(db.clone());
        let rec = AuthzAuditRecord {
            actor_id: "actor-audit-1".to_owned(),
            actor_source: "opaque_session".to_owned(),
            target_scope_kind: "resource".to_owned(),
            target_scope_id: Some("tenant:t1".to_owned()),
            action: "order:write".to_owned(),
            outcome: AuthzOutcome::Denied {
                reason_code: "NO_MATCHING_GRANT".to_owned(),
            },
            delegation_id: None,
            delegator_id: None,
            execution_id: None,
            task_name: None,
            correlation_id: Some("corr-123".to_owned()),
            oauth_constrained: false,
            occurred_at: EpochMs::from_millis(5_000),
        };
        pool.record_authz_event("evt-1", &rec)
            .await
            .expect("record");

        let list = pool
            .list_authz_events_for_actor("actor-audit-1", 10)
            .await
            .expect("list");
        assert_eq!(list.len(), 1);
        assert_eq!(
            list.first().map(|(_, r)| r.action.as_str()),
            Some("order:write")
        );

        // Corrupt stored actor_source directly and verify fail-closed CorruptFact.
        {
            let mut tx = db.begin().await.expect("begin");
            tx.execute(
                DbQuery::new(
                    "UPDATE iam_authz_audit_events SET actor_source = $1 WHERE event_id = $2",
                )
                .bind("garbage_source")
                .bind("evt-1"),
            )
            .await
            .expect("corrupt audit row");
            tx.commit().await.expect("commit");
        }

        let err = pool
            .list_authz_events_for_actor("actor-audit-1", 10)
            .await
            .expect_err("corrupt audit row must fail closed");
        assert!(matches!(err, IamStoreError::Corrupt(_)), "got {err:?}");
        db.close().await;
    }
}

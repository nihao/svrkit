#![cfg(all(feature = "sqlite", any(feature = "identity", feature = "access")))]
#![forbid(unsafe_code)]

#[cfg(feature = "identity")]
#[expect(clippy::expect_used, reason = "test suite assertions and helpers")]
mod identity_tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use svrkit_core::EpochMs;
    use svrkit_iam::account::{AccountError, AccountStatus, ExternalIdentityLink};
    use svrkit_iam::identity::{
        IdentityBinding, IdentityRejectReason, RefreshRotationPolicy, SessionRejectReason,
        hash_opaque_token,
    };
    use svrkit_iam::principal::{PrincipalId, PrincipalKind, PrincipalSource};
    use svrkit_iam::sqlite::{
        IAM_ACCOUNTS_TABLE, IAM_EXTERNAL_IDENTITIES_TABLE, IAM_SESSIONS_TABLE, NewSqliteSession,
        SqliteIamError, SqliteRefreshOutcome, bind_external_identity, create_account,
        ensure_iam_tables, iam_schema_migration, insert_session, invalidate_account_credentials,
        load_account, resolve_external_identity, revoke_all_account_sessions, revoke_session,
        rotate_refresh_token_hash, update_account_status, verify_access_token_hash,
    };
    use svrkit_sqlite::rusqlite::params;
    use svrkit_sqlite::{SqliteError, SqlitePool, SqlitePoolConfig};

    struct TempDbDir {
        dir: PathBuf,
    }

    impl TempDbDir {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicUsize = AtomicUsize::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("svrkit_sqlite_iam_{prefix}_{pid}_{id}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { dir }
        }

        fn db_path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }

        fn dir(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TempDbDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.dir());
        }
    }

    fn pid(raw: &str) -> PrincipalId {
        PrincipalId::parse(raw).expect("valid principal id")
    }

    fn prod_binding() -> IdentityBinding<'static> {
        IdentityBinding::new("https://id.example", "core-service", "prod")
    }

    fn setup_in_memory_pool() -> SqlitePool {
        let pool = SqlitePool::open_in_memory().expect("open in-memory pool");
        pool.migrate(&[iam_schema_migration(1)])
            .expect("apply iam schema migration");
        pool
    }

    #[test]
    fn ensure_iam_tables_and_migration_are_idempotent() {
        let pool = SqlitePool::open_in_memory().expect("open in-memory pool");
        pool.write_tx::<_, SqliteError, _>(|tx| {
            ensure_iam_tables(tx)?;
            ensure_iam_tables(tx)?;
            Ok(())
        })
        .expect("ensure_iam_tables idempotent");

        let migrated = setup_in_memory_pool();
        let report = migrated
            .migrate(&[iam_schema_migration(1)])
            .expect("re-running iam migration is a no-op");
        assert_eq!(report.already_applied, 1);
        assert_eq!(report.newly_applied, 0);
    }

    #[test]
    fn account_lifecycle_cas_disable_auto_revokes_and_reenable_keeps_watermark_monotonic() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-lifecycle-1");
        let a1 = hash_opaque_token("access-v1");
        let r1 = hash_opaque_token("refresh-v1");
        let a2 = hash_opaque_token("access-v2");

        // Missing account returns None / NotFound.
        let missing = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect("load missing");
        assert!(missing.is_none());

        let err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                update_account_status(
                    tx,
                    &acct_id,
                    1,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(1_000),
                )
            })
            .expect_err("missing account update fails");
        assert!(matches!(
            err,
            SqliteIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE
            }
        ));

        // Create account + duplicate conflict.
        let created = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                create_account(
                    tx,
                    acct_id.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(1_000),
                )
            })
            .expect("create account");
        assert_eq!(created.account.version, 1);
        assert_eq!(created.account.auth_version, 1);
        assert_eq!(created.account.status, AccountStatus::Active);
        assert_eq!(created.account.revocation_watermark, None);

        let dup_err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                create_account(
                    tx,
                    acct_id.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(1_001),
                )
            })
            .expect_err("duplicate account fails");
        assert!(matches!(
            dup_err,
            SqliteIamError::AlreadyExists {
                entity: IAM_ACCOUNTS_TABLE
            }
        ));

        // Insert an active session for this account.
        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-lc-1",
                    principal_id: &acct_id,
                    binding: prod_binding(),
                    auth_version: 1,
                    access_token_hash: &a1,
                    refresh_token_hash: Some(&r1),
                    issued_at: EpochMs::from_millis(1_100),
                    access_expires_at: EpochMs::from_millis(10_000),
                    refresh_expires_at: Some(EpochMs::from_millis(50_000)),
                    absolute_expires_at: Some(EpochMs::from_millis(100_000)),
                },
            )
        })
        .expect("insert session");

        // Verify session is active.
        let verified = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a1,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(1_500),
                )
            })
            .expect("active session verifies");
        assert_eq!(verified.principal().id, acct_id);
        assert_eq!(verified.session_id(), "sess-lc-1");

        // CAS version conflict rejected without mutating row.
        let cas_err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                update_account_status(
                    tx,
                    &acct_id,
                    99,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("CAS conflict");
        assert!(matches!(
            cas_err,
            SqliteIamError::Account(AccountError::VersionConflict {
                expected: 99,
                actual: 1
            })
        ));

        // Disable account -> bumps version & auth_version, sets watermark, auto-revokes active sessions.
        let disabled = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                update_account_status(
                    tx,
                    &acct_id,
                    1,
                    AccountStatus::Disabled,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect("disable account");
        assert!(disabled.invalidate_sessions);
        assert_eq!(disabled.account.version, 2);
        assert_eq!(disabled.account.auth_version, 2);
        assert_eq!(
            disabled.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );
        assert_eq!(disabled.account.status, AccountStatus::Disabled);

        // Session row was revoked in the same tx.
        let revoked_flag: i64 = pool
            .read::<_, SqliteError, _>(|conn| {
                Ok(conn.query_row(
                    "SELECT revoked FROM iam_sessions WHERE session_id = 'sess-lc-1'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .expect("read revoked flag");
        assert_eq!(revoked_flag, 1);

        let err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a1,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_100),
                )
            })
            .expect_err("disabled account session denied");
        assert!(matches!(
            err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));

        // Suspend at an earlier timestamp preserves watermark monotonically.
        let suspended = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                update_account_status(
                    tx,
                    &acct_id,
                    2,
                    AccountStatus::Suspended,
                    EpochMs::from_millis(1_800),
                )
            })
            .expect("suspend account");
        assert_eq!(suspended.account.version, 3);
        assert_eq!(suspended.account.auth_version, 3);
        assert_eq!(
            suspended.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );

        // Re-enable keeps auth_version & revocation_watermark monotonic.
        let reactivated = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                update_account_status(
                    tx,
                    &acct_id,
                    3,
                    AccountStatus::Active,
                    EpochMs::from_millis(3_000),
                )
            })
            .expect("re-enable account");
        assert!(!reactivated.invalidate_sessions);
        assert_eq!(reactivated.account.version, 4);
        assert_eq!(reactivated.account.auth_version, 3);
        assert_eq!(
            reactivated.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );

        let loaded = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect("load reactivated")
            .expect("account exists");
        assert_eq!(loaded, reactivated.account);

        // Old session remains revoked after re-enable.
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a1,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(3_100),
                )
            })
            .expect_err("old session stays revoked after re-enable");
        assert!(matches!(
            err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));

        // Fresh session issued with current auth_version and issued_at >= watermark succeeds.
        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-lc-2",
                    principal_id: &acct_id,
                    binding: prod_binding(),
                    auth_version: 3,
                    access_token_hash: &a2,
                    refresh_token_hash: None,
                    issued_at: EpochMs::from_millis(3_000),
                    access_expires_at: EpochMs::from_millis(20_000),
                    refresh_expires_at: None,
                    absolute_expires_at: None,
                },
            )
        })
        .expect("insert fresh post-reenable session");

        let verified2 = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a2,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(3_500),
                )
            })
            .expect("fresh session verifies");
        assert_eq!(verified2.session_id(), "sess-lc-2");
    }

    #[test]
    fn credential_invalidation_and_auth_version_mismatch_fail_closed_as_revoked() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-cred-1");
        let a1 = hash_opaque_token("cred-access-1");
        let r1 = hash_opaque_token("cred-refresh-1");
        let a2 = hash_opaque_token("cred-access-2");
        let policy = RefreshRotationPolicy::new(5_000, 30_000).expect("valid policy");

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-cred-1",
                    principal_id: &acct_id,
                    binding: prod_binding(),
                    auth_version: 1,
                    access_token_hash: &a1,
                    refresh_token_hash: Some(&r1),
                    issued_at: EpochMs::from_millis(1_200),
                    access_expires_at: EpochMs::from_millis(20_000),
                    refresh_expires_at: Some(EpochMs::from_millis(60_000)),
                    absolute_expires_at: None,
                },
            )
        })
        .expect("setup account and session");

        // Invalidate credentials atomically bumps auth_version + watermark and revokes active sessions.
        let invalidated = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                invalidate_account_credentials(tx, &acct_id, 1, EpochMs::from_millis(2_000))
            })
            .expect("invalidate credentials");
        assert!(invalidated.invalidate_sessions);
        assert_eq!(invalidated.account.version, 2);
        assert_eq!(invalidated.account.auth_version, 2);
        assert_eq!(
            invalidated.account.revocation_watermark,
            Some(EpochMs::from_millis(2_000))
        );

        // Old access token fails closed with Revoked.
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a1,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_500),
                )
            })
            .expect_err("invalidated access token rejected");
        assert!(matches!(
            err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));

        // Old refresh token also fails closed with Revoked.
        let refresh_err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r1,
                    &hash_opaque_token("next-a"),
                    &hash_opaque_token("next-r"),
                    prod_binding(),
                    policy,
                    EpochMs::from_millis(2_500),
                )
            })
            .expect_err("invalidated refresh token rejected");
        assert!(matches!(
            refresh_err,
            SqliteIamError::Session(SessionRejectReason::Revoked)
        ));

        // Even if a session row had revoked=0 and issued_at>=watermark, auth_version mismatch alone
        // forces revoked=true -> Revoked.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute(
                "INSERT INTO iam_sessions \
             (session_id, principal_id, issuer, application, environment, auth_version, \
              access_token_hash, current_refresh_hash, previous_refresh_hash, \
              issued_at_ms, access_expires_at_ms, refresh_expires_at_ms, absolute_expires_at_ms, \
              revoked, revoked_at_ms) \
             VALUES ('sess-stale-av', ?1, 'https://id.example', 'core-service', 'prod', 1, \
                     ?2, NULL, NULL, 2500, 20000, NULL, NULL, 0, NULL)",
                params![acct_id.as_str(), a2],
            )?;
            Ok(())
        })
        .expect("seed stale auth_version session");

        let stale_err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a2,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(3_000),
                )
            })
            .expect_err("auth_version mismatch rejected");
        assert!(matches!(
            stale_err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));
    }

    #[test]
    fn external_identity_bind_resolve_and_duplicate_conflict() {
        let pool = setup_in_memory_pool();
        let acct1 = pid("acct-ext-1");
        let acct2 = pid("acct-ext-2");
        let link1 = ExternalIdentityLink::new("https://idp.example", "tenant-a", "sub-100")
            .expect("valid link1");
        let link2 = ExternalIdentityLink::new("https://idp.example", "tenant-a", "sub-200")
            .expect("valid link2");

        // Binding to non-existent account fails with NotFound.
        let err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                bind_external_identity(tx, &link1, &acct1, EpochMs::from_millis(1_000))
            })
            .expect_err("missing account fails");
        assert!(matches!(
            err,
            SqliteIamError::NotFound {
                entity: IAM_ACCOUNTS_TABLE
            }
        ));

        // Unbound link resolves to None.
        let none = pool
            .read::<_, SqliteIamError, _>(|conn| resolve_external_identity(conn, &link1))
            .expect("resolve unbound");
        assert_eq!(none, None);

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct1.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            create_account(
                tx,
                acct2.clone(),
                PrincipalKind::Service,
                EpochMs::from_millis(1_000),
            )?;
            bind_external_identity(tx, &link1, &acct1, EpochMs::from_millis(1_100))?;
            bind_external_identity(tx, &link2, &acct1, EpochMs::from_millis(1_200))?;
            Ok(())
        })
        .expect("create accounts and bind links");

        assert_eq!(
            pool.read::<_, SqliteIamError, _>(|conn| resolve_external_identity(conn, &link1))
                .expect("resolve link1"),
            Some(acct1.clone())
        );
        assert_eq!(
            pool.read::<_, SqliteIamError, _>(|conn| resolve_external_identity(conn, &link2))
                .expect("resolve link2"),
            Some(acct1.clone())
        );

        // Duplicate link (even targeting another account) fails with AlreadyExists.
        let dup = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                bind_external_identity(tx, &link1, &acct2, EpochMs::from_millis(1_300))
            })
            .expect_err("duplicate link fails");
        assert!(matches!(
            dup,
            SqliteIamError::AlreadyExists {
                entity: IAM_EXTERNAL_IDENTITIES_TABLE
            }
        ));
    }

    #[test]
    fn verify_access_token_hash_covers_binding_expiry_disabled_watermark_and_corruption() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-verify-1");
        let token_hash = hash_opaque_token("access-verify-1");
        let binding = prod_binding();

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-verify-1",
                    principal_id: &acct_id,
                    binding,
                    auth_version: 1,
                    access_token_hash: &token_hash,
                    refresh_token_hash: None,
                    issued_at: EpochMs::from_millis(1_000),
                    access_expires_at: EpochMs::from_millis(10_000),
                    refresh_expires_at: None,
                    absolute_expires_at: Some(EpochMs::from_millis(8_000)),
                },
            )
        })
        .expect("seed session");

        // Valid verification respects absolute_expires_at ceiling.
        let ok = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(7_999),
                )
            })
            .expect("valid access session");
        assert_eq!(ok.principal().id, acct_id);
        assert_eq!(ok.principal().kind, PrincipalKind::User);
        assert_eq!(ok.principal().source, PrincipalSource::OpaqueSession);
        assert_eq!(ok.effective_expires_at(), EpochMs::from_millis(8_000));
        assert_eq!(ok.binding(), binding);

        // Expired at exact effective expiry boundary.
        let expired = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(8_000),
                )
            })
            .expect_err("expired session");
        assert!(matches!(
            expired,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Expired))
        ));

        // Unrecognized hash.
        let unknown = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &hash_opaque_token("unknown-token"),
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("unknown token");
        assert!(matches!(
            unknown,
            SqliteIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized
            ))
        ));

        // Invalid input digest.
        for bad in ["", "has space", "has\nnewline", "has\0nul"] {
            let err = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    verify_access_token_hash(
                        conn,
                        bad,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(2_000),
                    )
                })
                .expect_err("bad digest rejected");
            assert!(matches!(
                err,
                SqliteIamError::InvalidInput {
                    field: "access_token_hash"
                }
            ));
        }

        // Wrong binding components fail closed with exact reasons.
        for (wrong_binding, expected_err) in [
            (
                IdentityBinding::new("https://other.example", "core-service", "prod"),
                IdentityRejectReason::IssuerMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", "other-service", "prod"),
                IdentityRejectReason::ApplicationMismatch,
            ),
            (
                IdentityBinding::new("https://id.example", "core-service", "staging"),
                IdentityRejectReason::EnvironmentMismatch,
            ),
            (
                IdentityBinding::new(" ", "core-service", "prod"),
                IdentityRejectReason::InvalidBinding,
            ),
        ] {
            let err = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    verify_access_token_hash(
                        conn,
                        &token_hash,
                        wrong_binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(2_000),
                    )
                })
                .expect_err("wrong binding rejected");
            assert!(matches!(err, SqliteIamError::Identity(reason) if reason == expected_err));
        }

        // Disabled account status (without session revocation) -> SubjectDisabled.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute(
                "UPDATE iam_accounts SET status = 'disabled' WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            Ok(())
        })
        .expect("set disabled directly");
        let disabled_err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("disabled account fails");
        assert!(matches!(
            disabled_err,
            SqliteIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::SubjectDisabled
            ))
        ));

        // Re-activate and set revocation watermark above issued_at -> Revoked.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute(
                "UPDATE iam_accounts SET status = 'active', revocation_watermark_ms = 1001 \
             WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            Ok(())
        })
        .expect("set watermark directly");
        let wm_err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("revocation watermark fails");
        assert!(matches!(
            wm_err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));
    }

    #[test]
    fn corrupt_database_rows_fail_closed_with_data_integrity_error() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-corrupt-1");
        let token_hash = hash_opaque_token("access-corrupt-1");

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-corrupt-1",
                    principal_id: &acct_id,
                    binding: prod_binding(),
                    auth_version: 1,
                    access_token_hash: &token_hash,
                    refresh_token_hash: None,
                    issued_at: EpochMs::from_millis(1_000),
                    access_expires_at: EpochMs::from_millis(10_000),
                    refresh_expires_at: None,
                    absolute_expires_at: None,
                },
            )
        })
        .expect("seed account & session");

        // 1. Corrupt account status.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute(
                "UPDATE iam_accounts SET status = 'unknown_status' WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            Ok(())
        })
        .expect("corrupt status");
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect_err("corrupt status fails closed");
        assert!(matches!(
            err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_ACCOUNTS_TABLE && fact.field == "status"
        ));
        let err_verify = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("verify fails closed on corrupt status");
        assert!(matches!(err_verify, SqliteIamError::Corrupt(_)));

        // 2. Corrupt principal_kind.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute(
                "UPDATE iam_accounts SET status = 'active', principal_kind = 'alien' \
             WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            Ok(())
        })
        .expect("corrupt principal_kind");
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect_err("corrupt principal_kind fails closed");
        assert!(matches!(
            err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_ACCOUNTS_TABLE && fact.field == "principal_kind"
        ));

        // 3. Negative version & auth_version (bypassing CHECK constraints to simulate legacy/corrupt DB).
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            tx.execute(
                "UPDATE iam_accounts SET principal_kind = 'user', version = -3 \
             WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            tx.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            Ok(())
        })
        .expect("corrupt version");
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect_err("negative version fails closed");
        assert!(matches!(
            err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_ACCOUNTS_TABLE && fact.field == "version"
        ));

        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            tx.execute(
                "UPDATE iam_accounts SET version = 1, auth_version = -1 \
             WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            tx.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            Ok(())
        })
        .expect("corrupt auth_version");
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| load_account(conn, &acct_id))
            .expect_err("negative auth_version fails closed");
        assert!(matches!(
            err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_ACCOUNTS_TABLE && fact.field == "auth_version"
        ));

        // 4. Corrupt revoked flag in iam_sessions.
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            tx.execute(
                "UPDATE iam_accounts SET auth_version = 1 WHERE principal_id = ?1",
                params![acct_id.as_str()],
            )?;
            tx.execute(
                "UPDATE iam_sessions SET revoked = 2 WHERE session_id = 'sess-corrupt-1'",
                [],
            )?;
            tx.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            Ok(())
        })
        .expect("corrupt revoked flag");
        let err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &token_hash,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("corrupt revoked flag fails closed");
        assert!(matches!(
            err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_SESSIONS_TABLE && fact.field == "revoked"
        ));

        // 5. Orphaned session row (when FK enforcement is disabled on a legacy/corrupt DB) -> Corrupt.
        let no_fk_pool = SqlitePool::open_in_memory_with_config(
            SqlitePoolConfig::new().with_foreign_keys(false),
        )
        .expect("open no-fk pool");
        no_fk_pool
            .migrate(&[iam_schema_migration(1)])
            .expect("migrate");
        let orphan_hash = hash_opaque_token("orphan-access");
        no_fk_pool
            .write_tx::<_, SqliteError, _>(|tx| {
                tx.execute(
                    "INSERT INTO iam_sessions \
                 (session_id, principal_id, issuer, application, environment, auth_version, \
                  access_token_hash, issued_at_ms, access_expires_at_ms, revoked) \
                 VALUES ('sess-orphan', 'ghost-user', 'https://id.example', 'core-service', \
                         'prod', 1, ?1, 1000, 10000, 0)",
                    params![orphan_hash],
                )?;
                Ok(())
            })
            .expect("insert orphan session");
        let orphan_err = no_fk_pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &orphan_hash,
                    prod_binding(),
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(2_000),
                )
            })
            .expect_err("orphan session fails closed");
        assert!(matches!(
            orphan_err,
            SqliteIamError::Corrupt(ref fact)
                if fact.entity == IAM_SESSIONS_TABLE && fact.field == "principal_id"
        ));
    }

    #[test]
    fn rfc9700_refresh_rotation_and_replay_revocation_persists_across_commit() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-rfc9700");
        let binding = prod_binding();
        let policy = RefreshRotationPolicy::new(5_000, 20_000).expect("valid policy");

        let a1 = hash_opaque_token("access-1");
        let r1 = hash_opaque_token("refresh-1");
        let a2 = hash_opaque_token("access-2");
        let r2 = hash_opaque_token("refresh-2");
        let a3 = hash_opaque_token("access-3");
        let r3 = hash_opaque_token("refresh-3");

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-rfc9700-1",
                    principal_id: &acct_id,
                    binding,
                    auth_version: 1,
                    access_token_hash: &a1,
                    refresh_token_hash: Some(&r1),
                    issued_at: EpochMs::from_millis(1_000),
                    access_expires_at: EpochMs::from_millis(6_000),
                    refresh_expires_at: Some(EpochMs::from_millis(21_000)),
                    absolute_expires_at: Some(EpochMs::from_millis(25_000)),
                },
            )
        })
        .expect("seed refresh session");

        // Wrong binding rejects without mutating the session.
        let wrong_env_err = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r1,
                    &a2,
                    &r2,
                    IdentityBinding::new("https://id.example", "core-service", "dev"),
                    policy,
                    EpochMs::from_millis(4_000),
                )
            })
            .expect_err("wrong binding rejected");
        assert!(matches!(
            wrong_env_err,
            SqliteIamError::Identity(IdentityRejectReason::EnvironmentMismatch)
        ));

        // Step 1: Legitimate rotation with r1 -> r2 (capped by absolute_expires_at = 25_000? 4_000+20_000=24_000).
        let rotated = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r1,
                    &a2,
                    &r2,
                    binding,
                    policy,
                    EpochMs::from_millis(4_000),
                )
            })
            .expect("rotate r1 -> r2");
        assert_eq!(
            rotated,
            SqliteRefreshOutcome::Rotated {
                session_id: "sess-rfc9700-1".to_owned(),
                principal_id: acct_id.clone(),
                auth_version: 1,
                access_expires_at: EpochMs::from_millis(9_000),
                refresh_expires_at: EpochMs::from_millis(24_000),
            }
        );

        // Old access hash a1 is now unrecognized; new access hash a2 verifies cleanly.
        let old_a1 = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a1,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(4_500),
                )
            })
            .expect_err("old access hash replaced");
        assert!(matches!(
            old_a1,
            SqliteIamError::Identity(IdentityRejectReason::Session(
                SessionRejectReason::Unrecognized
            ))
        ));
        let active_a2 = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a2,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(4_500),
                )
            })
            .expect("new access hash verifies");
        assert_eq!(
            active_a2.effective_expires_at(),
            EpochMs::from_millis(9_000)
        );

        // Step 2: Replay of previous refresh token r1 -> Ok(FamilyRevoked) committed across write_tx!
        let replay_outcome = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r1,
                    &a3,
                    &r3,
                    binding,
                    policy,
                    EpochMs::from_millis(5_000),
                )
            })
            .expect("replay returns Ok(FamilyRevoked) so tx commits revocation");
        assert_eq!(
            replay_outcome,
            SqliteRefreshOutcome::FamilyRevoked {
                session_id: "sess-rfc9700-1".to_owned(),
                principal_id: acct_id.clone(),
            }
        );

        // Step 3: Both the legitimate current access token (a2) AND refresh token (r2) are now denied!
        let access_after_replay = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a2,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(5_001),
                )
            })
            .expect_err("access token denied after family revocation");
        assert!(matches!(
            access_after_replay,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));

        let refresh_after_replay = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r2,
                    &a3,
                    &r3,
                    binding,
                    policy,
                    EpochMs::from_millis(5_001),
                )
            })
            .expect_err("legitimate refresh token denied after family revocation");
        assert!(matches!(
            refresh_after_replay,
            SqliteIamError::Session(SessionRejectReason::Revoked)
        ));
    }

    #[test]
    fn session_validation_redaction_and_revocation_helpers() {
        let pool = setup_in_memory_pool();
        let acct_id = pid("acct-sess-helpers");
        let binding = prod_binding();
        let a1 = hash_opaque_token("helper-access-1");
        let a2 = hash_opaque_token("helper-access-2");
        let r1 = hash_opaque_token("helper-refresh-1");

        // NewSqliteSession Debug redacts token hashes.
        let spec = NewSqliteSession {
            session_id: "sess-h-1",
            principal_id: &acct_id,
            binding,
            auth_version: 1,
            access_token_hash: &a1,
            refresh_token_hash: Some(&r1),
            issued_at: EpochMs::from_millis(1_000),
            access_expires_at: EpochMs::from_millis(5_000),
            refresh_expires_at: Some(EpochMs::from_millis(10_000)),
            absolute_expires_at: None,
        };
        let dbg_str = format!("{spec:?}");
        assert!(dbg_str.contains("<redacted>"));
        assert!(!dbg_str.contains(&a1));
        assert!(!dbg_str.contains(&r1));

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::Client,
                EpochMs::from_millis(1_000),
            )?;
            Ok(())
        })
        .expect("create account");

        // Reject inverted expiry and mismatched refresh_expires_at.
        let inverted = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                insert_session(
                    tx,
                    &NewSqliteSession {
                        access_expires_at: EpochMs::from_millis(1_000),
                        ..spec
                    },
                )
            })
            .expect_err("access_expires_at == issued_at rejected");
        assert!(matches!(
            inverted,
            SqliteIamError::InvalidInput {
                field: "access_expires_at"
            }
        ));

        let missing_refresh_exp = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                insert_session(
                    tx,
                    &NewSqliteSession {
                        refresh_expires_at: None,
                        ..spec
                    },
                )
            })
            .expect_err("refresh hash without refresh_expires_at rejected");
        assert!(matches!(
            missing_refresh_exp,
            SqliteIamError::InvalidInput {
                field: "refresh_expires_at"
            }
        ));

        // Insert two active sessions, revoke one individually, then revoke remaining account sessions.
        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            insert_session(tx, &spec)?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-h-2",
                    access_token_hash: &a2,
                    refresh_token_hash: None,
                    refresh_expires_at: None,
                    ..spec
                },
            )?;
            Ok(())
        })
        .expect("insert two sessions");

        // Duplicate session_id rejected with AlreadyExists.
        let dup = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                insert_session(
                    tx,
                    &NewSqliteSession {
                        access_token_hash: &hash_opaque_token("unique-a"),
                        refresh_token_hash: None,
                        refresh_expires_at: None,
                        ..spec
                    },
                )
            })
            .expect_err("duplicate session_id rejected");
        assert!(matches!(
            dup,
            SqliteIamError::AlreadyExists {
                entity: IAM_SESSIONS_TABLE
            }
        ));

        // Revoke sess-h-1 idempotently.
        let first = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                revoke_session(tx, "sess-h-1", EpochMs::from_millis(2_000))
            })
            .expect("revoke first");
        assert!(first);
        let second = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                revoke_session(tx, "sess-h-1", EpochMs::from_millis(3_000))
            })
            .expect("revoke second is idempotent");
        assert!(!second);

        // Original revoked_at_ms preserved.
        let revoked_at: i64 = pool
            .read::<_, SqliteError, _>(|conn| {
                Ok(conn.query_row(
                    "SELECT revoked_at_ms FROM iam_sessions WHERE session_id = 'sess-h-1'",
                    [],
                    |row| row.get(0),
                )?)
            })
            .expect("read revoked_at_ms");
        assert_eq!(revoked_at, 2_000);

        // Revoke remaining account sessions (only sess-h-2 is active).
        let count = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                revoke_all_account_sessions(tx, &acct_id, EpochMs::from_millis(4_000))
            })
            .expect("revoke all");
        assert_eq!(count, 1);

        let count_again = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                revoke_all_account_sessions(tx, &acct_id, EpochMs::from_millis(5_000))
            })
            .expect("revoke all again");
        assert_eq!(count_again, 0);
    }

    #[test]
    fn wal_file_end_to_end_iam_persistence_and_replay_revocation_durability() {
        let temp = TempDbDir::new("wal_e2e");
        let db_path = temp.db_path("iam.db");
        let acct_id = pid("acct-wal-1");
        let binding = prod_binding();
        let link = ExternalIdentityLink::new("https://oidc.example", "app-1", "ext-42")
            .expect("valid link");
        let policy = RefreshRotationPolicy::new(10_000, 60_000).expect("valid policy");

        let a1 = hash_opaque_token("wal-access-1");
        let r1 = hash_opaque_token("wal-refresh-1");
        let a2 = hash_opaque_token("wal-access-2");
        let r2 = hash_opaque_token("wal-refresh-2");
        let a3 = hash_opaque_token("wal-access-3");
        let r3 = hash_opaque_token("wal-refresh-3");

        {
            let pool = SqlitePool::open_file(&db_path).expect("open WAL file pool");
            assert!(!pool.is_in_memory());
            pool.migrate(&[iam_schema_migration(1)])
                .expect("migrate WAL DB");

            pool.write_tx::<_, SqliteIamError, _>(|tx| {
                create_account(
                    tx,
                    acct_id.clone(),
                    PrincipalKind::User,
                    EpochMs::from_millis(10_000),
                )?;
                bind_external_identity(tx, &link, &acct_id, EpochMs::from_millis(10_100))?;
                insert_session(
                    tx,
                    &NewSqliteSession {
                        session_id: "sess-wal-1",
                        principal_id: &acct_id,
                        binding,
                        auth_version: 1,
                        access_token_hash: &a1,
                        refresh_token_hash: Some(&r1),
                        issued_at: EpochMs::from_millis(10_200),
                        access_expires_at: EpochMs::from_millis(20_200),
                        refresh_expires_at: Some(EpochMs::from_millis(70_200)),
                        absolute_expires_at: Some(EpochMs::from_millis(200_000)),
                    },
                )
            })
            .expect("seed WAL IAM state");

            // Read pool (PRAGMA query_only = ON) verifies access token and resolves external identity.
            let resolved = pool
                .read::<_, SqliteIamError, _>(|conn| resolve_external_identity(conn, &link))
                .expect("resolve on WAL reader");
            assert_eq!(resolved, Some(acct_id.clone()));

            let verified = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    verify_access_token_hash(
                        conn,
                        &a1,
                        binding,
                        PrincipalSource::OpaqueSession,
                        EpochMs::from_millis(15_000),
                    )
                })
                .expect("verify on WAL reader");
            assert_eq!(verified.principal().id, acct_id);

            // Rotate r1 -> r2, then replay r1 -> FamilyRevoked committed to WAL.
            let rotated = pool
                .write_tx::<_, SqliteIamError, _>(|tx| {
                    rotate_refresh_token_hash(
                        tx,
                        &r1,
                        &a2,
                        &r2,
                        binding,
                        policy,
                        EpochMs::from_millis(16_000),
                    )
                })
                .expect("rotate on WAL writer");
            assert!(matches!(rotated, SqliteRefreshOutcome::Rotated { .. }));

            let revoked = pool
                .write_tx::<_, SqliteIamError, _>(|tx| {
                    rotate_refresh_token_hash(
                        tx,
                        &r1,
                        &a3,
                        &r3,
                        binding,
                        policy,
                        EpochMs::from_millis(17_000),
                    )
                })
                .expect("replay revoke commits on WAL writer");
            assert_eq!(
                revoked,
                SqliteRefreshOutcome::FamilyRevoked {
                    session_id: "sess-wal-1".to_owned(),
                    principal_id: acct_id.clone(),
                }
            );
        }

        // Reopen WAL DB from disk and verify revocation and external identity persisted durably.
        let reopened = SqlitePool::open_file(&db_path).expect("reopen WAL file pool");
        assert_eq!(
            reopened
                .read::<_, SqliteIamError, _>(|conn| resolve_external_identity(conn, &link))
                .expect("resolve after reopen"),
            Some(acct_id.clone())
        );
        let err_a2 = reopened
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &a2,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(18_000),
                )
            })
            .expect_err("revoked access token still denied after reopen");
        assert!(matches!(
            err_a2,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));
        let err_r2 = reopened
            .write_tx::<_, SqliteIamError, _>(|tx| {
                rotate_refresh_token_hash(
                    tx,
                    &r2,
                    &a3,
                    &r3,
                    binding,
                    policy,
                    EpochMs::from_millis(18_000),
                )
            })
            .expect_err("revoked refresh token still denied after reopen");
        assert!(matches!(
            err_r2,
            SqliteIamError::Session(SessionRejectReason::Revoked)
        ));
    }

    #[test]
    fn sqlite_iam_enforces_ddl_check_constraints_and_revoked_at_ms_fail_closed() {
        let pool = setup_in_memory_pool();
        let acct_id = PrincipalId::parse("acct-check-1").expect("valid id");
        let binding = prod_binding();
        let access_hash = hash_opaque_token("raw-check-access");

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            create_account(
                tx,
                acct_id.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )?;
            insert_session(
                tx,
                &NewSqliteSession {
                    session_id: "sess-check-1",
                    principal_id: &acct_id,
                    binding,
                    auth_version: 1,
                    access_token_hash: &access_hash,
                    refresh_token_hash: None,
                    issued_at: EpochMs::from_millis(1_000),
                    access_expires_at: EpochMs::from_millis(50_000),
                    refresh_expires_at: None,
                    absolute_expires_at: None,
                },
            )?;
            // CHECK constraints reject zero version, zero auth_version, and invalid revoked flag.
            assert!(
                tx.execute(
                    "UPDATE iam_accounts SET version = 0 WHERE principal_id = ?1",
                    [acct_id.as_str()],
                )
                .is_err()
            );
            assert!(
                tx.execute(
                    "UPDATE iam_sessions SET auth_version = 0 WHERE session_id = 'sess-check-1'",
                    [],
                )
                .is_err()
            );
            assert!(
                tx.execute(
                    "UPDATE iam_sessions SET revoked = 2 WHERE session_id = 'sess-check-1'",
                    [],
                )
                .is_err()
            );
            // Setting revoked_at_ms while revoked = 0 must still fail closed as Revoked on verify.
            tx.execute(
                "UPDATE iam_sessions SET revoked_at_ms = 2000 WHERE session_id = 'sess-check-1'",
                [],
            )
            .map_err(SqliteError::from)?;
            Ok(())
        })
        .expect("setup check constraints test");

        let err = pool
            .read::<_, SqliteIamError, _>(|conn| {
                verify_access_token_hash(
                    conn,
                    &access_hash,
                    binding,
                    PrincipalSource::OpaqueSession,
                    EpochMs::from_millis(3_000),
                )
            })
            .expect_err("revoked_at_ms alone must reject as Revoked");
        assert!(matches!(
            err,
            SqliteIamError::Identity(IdentityRejectReason::Session(SessionRejectReason::Revoked))
        ));
    }
}

#[cfg(feature = "access")]
mod access_audit_tests {
    use svrkit_core::EpochMs;
    use svrkit_iam::audit::{AuthzAuditRecord, AuthzOutcome};
    use svrkit_iam::sqlite::{
        IAM_AUTHZ_AUDIT_TABLE, MAX_AUTHZ_AUDIT_LIST_LIMIT, SqliteIamError, SqliteIamStore,
        authz_audit_schema_migration, ensure_authz_audit_table,
    };
    use svrkit_sqlite::{SqliteError, SqlitePool};

    fn make_record(actor_id: &str, occurred_at_ms: i64, outcome: AuthzOutcome) -> AuthzAuditRecord {
        AuthzAuditRecord {
            actor_id: actor_id.to_owned(),
            actor_source: "opaque_session".to_owned(),
            target_scope_kind: "project".to_owned(),
            target_scope_id: Some("proj-1".to_owned()),
            action: "deploy".to_owned(),
            outcome,
            delegation_id: Some("del-1".to_owned()),
            delegator_id: Some("u-lead".to_owned()),
            execution_id: None,
            task_name: None,
            correlation_id: Some("corr-sqlite-audit".to_owned()),
            oauth_constrained: false,
            occurred_at: EpochMs::from_millis(occurred_at_ms),
        }
    }

    #[test]
    fn sqlite_iam_store_authz_audit_lifecycle_ordering_limits_and_fail_closed_corruption() {
        let store = SqliteIamStore::new();
        let pool = SqlitePool::open_in_memory().expect("open in-memory pool");

        pool.write_tx::<_, SqliteError, _>(|tx| {
            ensure_authz_audit_table(tx)?;
            ensure_authz_audit_table(tx)?;
            Ok(())
        })
        .expect("ensure_authz_audit_table is idempotent");

        let migrated = SqlitePool::open_in_memory().expect("open migrated pool");
        migrated
            .migrate(&[authz_audit_schema_migration(1)])
            .expect("apply authz audit migration");

        let r1 = make_record("u-actor-1", 1_000, AuthzOutcome::Allowed);
        let r2 = make_record(
            "u-actor-1",
            2_000,
            AuthzOutcome::Denied {
                reason_code: "NO_MATCHING_GRANT".to_owned(),
            },
        );
        let r_other = make_record("u-actor-2", 3_000, AuthzOutcome::Allowed);

        migrated
            .write_tx::<_, SqliteIamError, _>(|tx| {
                store.insert_authz_audit_event(tx, "evt-a", &r1)?;
                store.insert_authz_audit_event(tx, "evt-b", &r2)?;
                store.insert_authz_audit_event(tx, "evt-c", &r_other)?;
                Ok(())
            })
            .expect("insert audit events");

        // Duplicate event_id rejected.
        let dup = migrated
            .write_tx::<_, SqliteIamError, _>(|tx| store.insert_authz_audit_event(tx, "evt-a", &r1))
            .expect_err("duplicate event_id fails");
        assert!(matches!(
            dup,
            SqliteIamError::AlreadyExists {
                entity: IAM_AUTHZ_AUDIT_TABLE
            }
        ));

        // Bounded listing returns newest first scoped to actor_id.
        let actor1_all = migrated
            .read::<_, SqliteIamError, _>(|conn| {
                store.list_authz_audit_events_for_actor(conn, "u-actor-1", 10)
            })
            .expect("list actor 1");
        assert_eq!(
            actor1_all,
            vec![("evt-b".to_owned(), r2.clone()), ("evt-a".to_owned(), r1)]
        );

        let actor1_top1 = migrated
            .read::<_, SqliteIamError, _>(|conn| {
                store.list_authz_audit_events_for_actor(conn, "u-actor-1", 1)
            })
            .expect("list actor 1 limit 1");
        assert_eq!(actor1_top1, vec![("evt-b".to_owned(), r2)]);

        // Limit bounds enforced.
        for bad_limit in [0, -1, MAX_AUTHZ_AUDIT_LIST_LIMIT + 1] {
            let err = migrated
                .read::<_, SqliteIamError, _>(|conn| {
                    store.list_authz_audit_events_for_actor(conn, "u-actor-1", bad_limit)
                })
                .expect_err("bad limit fails");
            assert!(matches!(
                err,
                SqliteIamError::InvalidInput { field: "limit" }
            ));
        }

        // Corrupt enum/inconsistent allowed vs deny_reason_code/negative timestamp fail closed.
        migrated
            .write_tx::<_, SqliteError, _>(|tx| {
                tx.execute(
                    "UPDATE iam_authz_audit_events SET deny_reason_code = 'UNEXPECTED' WHERE event_id = 'evt-a'",
                    [],
                )?;
                Ok(())
            })
            .expect("corrupt allowed row");
        let corrupt = migrated
            .read::<_, SqliteIamError, _>(|conn| {
                store.list_authz_audit_events_for_actor(conn, "u-actor-1", 10)
            })
            .expect_err("corrupt row must fail closed");
        assert!(matches!(corrupt, SqliteIamError::Corrupt(_)));
    }
}

#[cfg(all(feature = "identity", feature = "access", feature = "testing"))]
mod shared_port_contracts {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use svrkit_core::EpochMs;
    use svrkit_iam::identity::{IdentityBinding, RefreshRotationPolicy, SessionRejectReason};
    use svrkit_iam::port::{
        AccountStore as _, IamStoreError, NewSession, RefreshRotationOutcome, RotateRefreshCommand,
        SessionStore as _,
    };
    use svrkit_iam::sqlite::{
        SqliteIamPoolStore, authz_audit_schema_migration, iam_schema_migration,
    };
    use svrkit_iam::testing::contract::{run_audit_contract, run_identity_contract};
    use svrkit_iam::{PrincipalId, PrincipalKind, PrincipalSource, hash_opaque_token};
    use svrkit_sqlite::SqlitePool;

    #[tokio::test]
    async fn sqlite_pool_store_passes_shared_iam_identity_and_audit_contracts() {
        let pool = SqlitePool::open_in_memory().expect("open in-memory sqlite");
        pool.migrate(&[iam_schema_migration(1), authz_audit_schema_migration(2)])
            .expect("apply iam migrations");
        let store = SqliteIamPoolStore::new(pool);

        run_identity_contract(&store, &store)
            .await
            .expect("sqlite store must pass shared identity contract");
        run_audit_contract(&store)
            .await
            .expect("sqlite store must pass shared audit contract");
    }

    #[tokio::test]
    async fn sqlite_refresh_rotation_future_drop_is_cancellation_safe() {
        let pool = SqlitePool::open_in_memory().expect("open in-memory sqlite");
        pool.migrate(&[iam_schema_migration(1)])
            .expect("apply iam migration");
        let store = SqliteIamPoolStore::new(pool);

        let pid = PrincipalId::parse("acct-cancel-1").expect("valid pid");
        let binding = IdentityBinding::new("https://id.cancel.test", "api", "prod");
        store
            .create_account(
                pid.clone(),
                PrincipalKind::User,
                EpochMs::from_millis(1_000),
            )
            .await
            .expect("create account");

        let a1 = hash_opaque_token("cancel-access-1");
        let r1 = hash_opaque_token("cancel-refresh-1");
        let a2 = hash_opaque_token("cancel-access-2");
        let r2 = hash_opaque_token("cancel-refresh-2");
        let a3 = hash_opaque_token("cancel-access-3");
        let r3 = hash_opaque_token("cancel-refresh-3");

        store
            .insert_session(&NewSession {
                session_id: "sess-cancel-1".to_owned(),
                principal_id: pid.clone(),
                issuer: binding.issuer.to_owned(),
                application: binding.application.to_owned(),
                environment: binding.environment.to_owned(),
                auth_version: 1,
                access_token_hash: a1.clone(),
                refresh_token_hash: Some(r1.clone()),
                issued_at: EpochMs::from_millis(1_000),
                access_expires_at: EpochMs::from_millis(60_000),
                refresh_expires_at: Some(EpochMs::from_millis(600_000)),
                absolute_expires_at: Some(EpochMs::from_millis(1_000_000)),
            })
            .await
            .expect("insert session");

        let policy = RefreshRotationPolicy::new(50_000, 500_000).expect("policy");
        let cmd = RotateRefreshCommand {
            presented_refresh_hash: &r1,
            next_access_hash: &a2,
            next_refresh_hash: &r2,
            expected_binding: binding,
            now: EpochMs::from_millis(10_000),
            policy,
        };

        // Poll the rotation future once and drop it immediately mid-`.await`.
        let cancelled_mid_flight = {
            let mut fut = pin!(store.rotate_refresh_token_hash(&cmd));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            matches!(fut.as_mut().poll(&mut cx), Poll::Pending)
        };
        assert!(
            cancelled_mid_flight,
            "offloaded SQLite write_tx_async must yield Pending on first poll"
        );

        // Wait briefly for any in-flight blocking closure to settle.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Post-cancellation DB state MUST be strictly atomic: either cleanly rotated to (a2, r2)
        // or cleanly unrotated at (a1, r1) — never corrupted or half-written.
        let a2_ok = store
            .verify_access_token_hash(
                &a2,
                binding,
                PrincipalSource::OpaqueSession,
                EpochMs::from_millis(15_000),
            )
            .await
            .is_ok();
        let a1_ok = store
            .verify_access_token_hash(
                &a1,
                binding,
                PrincipalSource::OpaqueSession,
                EpochMs::from_millis(15_000),
            )
            .await
            .is_ok();
        assert!(
            a2_ok ^ a1_ok,
            "exactly one of old (a1={a1_ok}) or new (a2={a2_ok}) access tokens must be active"
        );

        if a2_ok {
            // Replaying r1 now MUST trigger RFC 9700 family revocation and commit cleanly.
            let replay = store
                .rotate_refresh_token_hash(&RotateRefreshCommand {
                    presented_refresh_hash: &r1,
                    next_access_hash: &a3,
                    next_refresh_hash: &r3,
                    expected_binding: binding,
                    now: EpochMs::from_millis(20_000),
                    policy,
                })
                .await
                .expect("replay check succeeds with FamilyRevoked");
            assert!(matches!(
                replay,
                RefreshRotationOutcome::FamilyRevoked { .. }
            ));

            let after = store
                .rotate_refresh_token_hash(&RotateRefreshCommand {
                    presented_refresh_hash: &r2,
                    next_access_hash: &a3,
                    next_refresh_hash: &r3,
                    expected_binding: binding,
                    now: EpochMs::from_millis(21_000),
                    policy,
                })
                .await;
            assert!(matches!(
                after,
                Err(IamStoreError::Session(SessionRejectReason::Revoked))
            ));
        }
    }
}

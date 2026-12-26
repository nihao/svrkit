#![forbid(unsafe_code)]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "test suite assertions and helpers"
)]
//! Conditional real PostgreSQL integration tests for `svrkit-postgres`.
//!
//! All tests are marked `#[ignore = "requires SVRKIT_TEST_PG_URL"]` so running
//! `cargo test -p svrkit-postgres` without a live database explicitly marks them ignored
//! rather than falsely claiming they passed.
//!
//! Run against a disposable PostgreSQL 17 superuser instance with:
//! ```text
//! SVRKIT_TEST_PG_URL="postgres://postgres:postgres@127.0.0.1:5432/postgres" \
//!   cargo test -p svrkit-postgres --test postgres -- --ignored
//! ```

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::postgres::PgConnectOptions;
use sqlx::{Executor as _, PgPool};
use svrkit_core::{
    ClassifyRetry as _, EpochMicros, IdempotencyOutcome, IdempotencyScope, RetryClass,
};
use svrkit_postgres::{
    ExpectedMigration, IdempotencyRequest, MigrationDrift, NewIdempotencyReceipt, PgError,
    PgIdempotencyError, PgIdempotencyStore, PgPoolConfig, PgSessionConfig, QualifiedTable,
    ReadinessCheckConfig, RuntimeRolePolicy, TxIsolation, TxReplayability, TxRetryError,
    TxRetryPolicy, assert_runtime_role, check_connection_clean, check_database_readiness,
    classify_sqlx_error, connect_pool, connect_pool_with_options, connect_pool_with_role_check,
    database_readiness_probe, ping_pool, retry_idempotent_tx, retry_read_only_tx,
    retry_transaction, verify_runtime_role,
};
use svrkit_runtime::ProbeCheckResult;
use tokio::sync::{Barrier, oneshot};
use tokio::time::{Instant, timeout};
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

async fn drop_role_if_exists(pool: &PgPool, role: &str) {
    let drop_owned = format!("DROP OWNED BY {role}");
    let _ = sqlx::query(&drop_owned).execute(pool).await;
    let drop_role = format!("DROP ROLE IF EXISTS {role}");
    let _ = sqlx::query(&drop_role).execute(pool).await;
}

async fn wait_for_blocked_advisory_waiter(pool: &PgPool, holder_pid: i32) {
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS ( \
                 SELECT 1 \
                 FROM pg_catalog.pg_locks waiter \
                 JOIN pg_catalog.pg_locks holder \
                   ON holder.locktype = 'advisory' \
                  AND waiter.locktype = 'advisory' \
                  AND holder.classid = waiter.classid \
                  AND holder.objid = waiter.objid \
                  AND holder.objsubid = waiter.objsubid \
                  AND holder.granted \
                  AND NOT waiter.granted \
                 WHERE holder.pid = $1 \
             )",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await
        .expect("query pg_locks for blocked advisory waiter");
        if blocked {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for peer transaction to block on advisory lock held by pid {holder_pid}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn hardened_pool_session_timeouts_and_after_release_eviction() {
    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();

        // 1. Verify pinned search_path and well-separated timeouts (statement_timeout > lock_timeout).
        let cfg = PgPoolConfig::hardened(2)
            .with_application_name("svrkit-pg-test")
            .with_session(
                PgSessionConfig::hardened()
                    .with_statement_timeout(Some(Duration::from_millis(400)))
                    .with_lock_timeout(Some(Duration::from_millis(100)))
                    .with_idle_in_transaction_session_timeout(Some(Duration::from_secs(5))),
            );
        let pool = connect_pool(&url, &cfg).await.expect("connect hardened pool");
        ping_pool(&pool).await.expect("ping pool");

        let (search_path, stmt_timeout, lock_timeout, idle_tx_timeout): (
            String,
            String,
            String,
            String,
        ) = sqlx::query_as(
            "SELECT pg_catalog.current_setting('search_path'), \
                    pg_catalog.current_setting('statement_timeout'), \
                    pg_catalog.current_setting('lock_timeout'), \
                    pg_catalog.current_setting('idle_in_transaction_session_timeout')",
        )
        .fetch_one(&pool)
        .await
        .expect("read session settings");

        assert_eq!(search_path, "pg_catalog");
        assert_eq!(stmt_timeout, "400ms");
        assert_eq!(lock_timeout, "100ms");
        assert_eq!(idle_tx_timeout, "5s");

        // 2. statement_timeout (400ms) cancels pg_sleep(2) with exact SQLSTATE 57014 (Permanent).
        let sleep_err = sqlx::query("SELECT pg_catalog.pg_sleep(2)")
            .execute(&pool)
            .await
            .expect_err("pg_sleep must be cancelled by statement_timeout");
        assert_eq!(
            sleep_err
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("57014")
        );
        assert_eq!(classify_sqlx_error(&sleep_err), RetryClass::Permanent);

        // 3. lock_timeout (100ms < 400ms statement_timeout) cancels contended advisory lock with exact SQLSTATE 55P03 (Transient).
        let lock_key: i64 = (Uuid::new_v4().as_u128() as i64) | 1;
        let mut holder_tx = pool.begin().await.expect("begin holder tx");
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *holder_tx)
            .await
            .expect("acquire holder lock");

        let mut waiter_tx = pool.begin().await.expect("begin waiter tx");
        let lock_err = sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(lock_key)
            .execute(&mut *waiter_tx)
            .await
            .expect_err("waiter must fail with lock_timeout");
        assert_eq!(
            lock_err
                .as_database_error()
                .and_then(|e| e.code())
                .as_deref(),
            Some("55P03")
        );
        assert_eq!(classify_sqlx_error(&lock_err), RetryClass::Transient);
        waiter_tx.rollback().await.expect("rollback waiter");
        holder_tx.rollback().await.expect("rollback holder");
        pool.close().await;

        // 4. after_release: clean connection is reused; dirty BEGIN / search_path / read-only are evicted.
        let single_cfg = PgPoolConfig::hardened(1);
        let single_pool = connect_pool(&url, &single_cfg)
            .await
            .expect("connect max_connections=1 pool");

        // 4a. Clean connection reuse & direct AFTER_RELEASE_HEALTH_SQL == true.
        let mut clean_1 = single_pool.acquire().await.expect("acquire clean 1");
        let pid_clean_1: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
            .fetch_one(&mut *clean_1)
            .await
            .expect("pid clean 1");
        assert!(
            check_connection_clean(&mut clean_1)
                .await
                .expect("health sql on clean conn"),
            "AFTER_RELEASE_HEALTH_SQL must return true on clean connection"
        );
        drop(clean_1);

        let mut clean_2 = single_pool.acquire().await.expect("acquire clean 2");
        let pid_clean_2: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
            .fetch_one(&mut *clean_2)
            .await
            .expect("pid clean 2");
        assert_eq!(
            pid_clean_1, pid_clean_2,
            "clean connection must be reused by pool"
        );

        // 4b. Active uncommitted BEGIN: AFTER_RELEASE_HEALTH_SQL directly returns false AND pool evicts on drop.
        clean_2.execute("BEGIN").await.expect("start raw BEGIN");
        // Advance statement timestamp past transaction_timestamp and verify read-only BEGIN is flagged dirty.
        sqlx::query("SELECT pg_catalog.pg_sleep(0.002)")
            .execute(&mut *clean_2)
            .await
            .expect("advance statement timestamp inside BEGIN");
        assert!(
            !check_connection_clean(&mut clean_2)
                .await
                .expect("health sql inside uncommitted BEGIN"),
            "AFTER_RELEASE_HEALTH_SQL must return false inside uncommitted BEGIN"
        );
        // Also verify XID-assigned write transaction fails AFTER_RELEASE_HEALTH_SQL immediately.
        let _: String = sqlx::query_scalar("SELECT pg_catalog.pg_current_xact_id()::text")
            .fetch_one(&mut *clean_2)
            .await
            .expect("assign xid");
        assert!(
            !check_connection_clean(&mut clean_2)
                .await
                .expect("health sql with assigned xid"),
            "AFTER_RELEASE_HEALTH_SQL must return false when XID is assigned"
        );
        // Drop the connection with an uncommitted BEGIN still open -> pool must evict it.
        drop(clean_2);

        let mut after_begin = single_pool
            .acquire()
            .await
            .expect("acquire fresh conn after dirty BEGIN");
        let (pid_after_begin, sp_after_begin): (i32, String) = sqlx::query_as(
            "SELECT pg_catalog.pg_backend_pid(), pg_catalog.current_setting('search_path')",
        )
        .fetch_one(&mut *after_begin)
        .await
        .expect("inspect conn after dirty BEGIN");
        assert_ne!(
            pid_clean_2, pid_after_begin,
            "after_release must discard connection dropped with uncommitted BEGIN"
        );
        assert!(
            check_connection_clean(&mut after_begin)
                .await
                .expect("health sql on fresh conn")
        );
        assert_eq!(sp_after_begin, "pg_catalog");

        // 4c. Tainted search_path eviction.
        after_begin
            .execute("SET search_path = public")
            .await
            .expect("taint search_path");
        drop(after_begin);

        let mut after_sp = single_pool.acquire().await.expect("acquire after sp taint");
        let (pid_after_sp, sp_fresh, ro_fresh): (i32, String, String) = sqlx::query_as(
            "SELECT pg_catalog.pg_backend_pid(), \
                    pg_catalog.current_setting('search_path'), \
                    pg_catalog.current_setting('transaction_read_only')",
        )
        .fetch_one(&mut *after_sp)
        .await
        .expect("inspect fresh conn after search_path taint");
        assert_ne!(
            pid_after_begin, pid_after_sp,
            "after_release must discard search_path-tainted connection"
        );
        assert_eq!(sp_fresh, "pg_catalog");
        assert_eq!(ro_fresh, "off");

        // 4d. Tainted read-only session eviction.
        after_sp
            .execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            .await
            .expect("taint read-only");
        drop(after_sp);

        let (pid_after_ro, ro_restored): (i32, String) = sqlx::query_as(
            "SELECT pg_catalog.pg_backend_pid(), pg_catalog.current_setting('transaction_read_only')",
        )
        .fetch_one(&single_pool)
        .await
        .expect("inspect fresh conn after read-only taint");
        assert_ne!(pid_after_sp, pid_after_ro);
        assert_eq!(ro_restored, "off");

        single_pool.close().await;
    })
    .await
    .expect("hardened_pool_session_timeouts_and_after_release_eviction timed out");
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn least_privilege_runtime_role_and_migration_inventory_readiness() {
    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let admin_pool = connect_pool(&url, &PgPoolConfig::admin(2))
            .await
            .expect("connect admin pool");

        let schema = ephemeral_name("svrkit_test_role");
        let forbidden_schema = ephemeral_name("svrkit_test_forbid");
        let role_name = ephemeral_name("svrkit_role");
        let role_password = format!("pw_{}", Uuid::new_v4().simple());

        let result = async {
            // Check whether PUBLIC already holds TEMP on the test DB so we do not alter DB-wide PUBLIC grants.
            let public_has_temp: bool = sqlx::query_scalar(
                "SELECT pg_catalog.has_database_privilege('public', pg_catalog.current_database(), 'TEMPORARY')",
            )
            .fetch_one(&admin_pool)
            .await
            .expect("check public temp");

            admin_pool
                .execute(format!("CREATE SCHEMA {schema}").as_str())
                .await
                .expect("create schema");
            admin_pool
                .execute(format!("CREATE SCHEMA {forbidden_schema}").as_str())
                .await
                .expect("create forbidden schema");

            let ledger_tbl =
                QualifiedTable::new(&schema, "_sqlx_migrations").expect("ledger table");
            let idem_tbl =
                QualifiedTable::new(&schema, "idempotency_receipts").expect("idem table");
            let upsert_tbl =
                QualifiedTable::new(&schema, "stateful_records").expect("insert_update table");
            let mutable_tbl = QualifiedTable::new(&schema, "items").expect("mutable table");
            let secret_tbl = QualifiedTable::new(&schema, "secret_admin").expect("secret table");

            admin_pool
                .execute(
                    format!(
                        "CREATE TABLE {ledger} (version bigint PRIMARY KEY, success boolean NOT NULL, checksum bytea NOT NULL); \
                         CREATE TABLE {upsert} (id uuid PRIMARY KEY, state text NOT NULL); \
                         CREATE TABLE {mutable} (id uuid PRIMARY KEY, label text NOT NULL); \
                         CREATE TABLE {secret} (id uuid PRIMARY KEY);",
                        ledger = ledger_tbl,
                        upsert = upsert_tbl,
                        mutable = mutable_tbl,
                        secret = secret_tbl,
                    )
                    .as_str(),
                )
                .await
                .expect("create minimal tables");

            let store = PgIdempotencyStore::new(idem_tbl.clone());
            admin_pool
                .execute(store.schema_ddl().as_str())
                .await
                .expect("create receipts table");

            let expected = vec![
                ExpectedMigration {
                    version: 1,
                    checksum: vec![0x11, 0x22, 0x33],
                },
                ExpectedMigration {
                    version: 2,
                    checksum: vec![0x44, 0x55, 0x66],
                },
            ];
            for exp in &expected {
                sqlx::query(&format!(
                    "INSERT INTO {ledger_tbl} (version, success, checksum) VALUES ($1, true, $2)"
                ))
                .bind(exp.version)
                .bind(&exp.checksum)
                .execute(&admin_pool)
                .await
                .expect("seed migration row");
            }

            let db_ident: String =
                sqlx::query_scalar("SELECT pg_catalog.quote_ident(pg_catalog.current_database())")
                    .fetch_one(&admin_pool)
                    .await
                    .expect("current db ident");

            admin_pool
                .execute(
                    format!(
                        "CREATE ROLE {role_name} LOGIN PASSWORD '{role_password}' \
                         NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT; \
                         GRANT CONNECT ON DATABASE {db_ident} TO {role_name}; \
                         REVOKE CREATE, TEMPORARY ON DATABASE {db_ident} FROM {role_name}; \
                         REVOKE ALL ON SCHEMA {schema} FROM PUBLIC, {role_name}; \
                         REVOKE ALL ON SCHEMA {forbidden_schema} FROM PUBLIC, {role_name}; \
                         GRANT USAGE ON SCHEMA {schema} TO {role_name}; \
                         REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM PUBLIC, {role_name}; \
                         GRANT SELECT ON TABLE {ledger_tbl} TO {role_name}; \
                         GRANT SELECT, INSERT ON TABLE {idem_tbl} TO {role_name}; \
                         GRANT SELECT, INSERT, UPDATE ON TABLE {upsert_tbl} TO {role_name}; \
                         GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {mutable_tbl} TO {role_name};"
                    )
                    .as_str(),
                )
                .await
                .expect("configure least-privilege role");

            let mut policy = RuntimeRolePolicy::new()
                .with_managed_schemas([schema.as_str(), forbidden_schema.as_str()])
                .with_required_usage_schemas([schema.as_str()])
                .with_forbidden_schemas([forbidden_schema.as_str()])
                .with_read_only_tables([ledger_tbl.qualified_name()])
                .with_append_only_tables([idem_tbl.qualified_name()])
                .with_insert_update_tables([upsert_tbl.qualified_name()])
                .with_mutable_tables([mutable_tbl.qualified_name()])
                .with_forbidden_tables([secret_tbl.qualified_name()]);
            policy.forbid_database_temp = !public_has_temp;

            // 1. Superuser admin connection MUST fail role verification.
            let mut admin_conn = admin_pool.acquire().await.expect("acquire admin conn");
            let admin_report = verify_runtime_role(&mut admin_conn, &policy)
                .await
                .expect("verify admin role");
            assert!(!admin_report.role_attributes_bounded);
            assert!(!admin_report.is_valid());
            assert!(matches!(
                assert_runtime_role(&mut admin_conn, &policy).await,
                Err(PgError::UnsafeRuntimeRole { .. })
            ));
            drop(admin_conn);

            assert!(matches!(
                connect_pool_with_role_check(&url, &PgPoolConfig::hardened(1), &policy).await,
                Err(PgError::UnsafeRuntimeRole { .. })
            ));

            // 2. Bounded runtime role MUST pass role verification, AFTER_RELEASE_HEALTH_SQL, and readiness.
            let role_opts = PgConnectOptions::from_str(&url)
                .expect("parse url")
                .username(&role_name)
                .password(&role_password);
            let role_pool = connect_pool_with_options(role_opts, &PgPoolConfig::hardened(2))
                .await
                .expect("connect bounded role pool");

            let mut role_conn = role_pool.acquire().await.expect("acquire role conn");
            let role_report = verify_runtime_role(&mut role_conn, &policy)
                .await
                .expect("verify bounded role");
            assert!(
                role_report.is_valid(),
                "expected valid runtime role report, violations: {:?}",
                role_report.violations()
            );
            drop(role_conn);

            let readiness_cfg = ReadinessCheckConfig::new()
                .with_role_policy(policy.clone())
                .with_migrations(ledger_tbl.clone(), expected.clone());
            check_database_readiness(&role_pool, &readiness_cfg)
                .await
                .expect("readiness check must pass");

            let probe = database_readiness_probe(role_pool.clone(), readiness_cfg.clone());
            assert_eq!(probe().await, ProbeCheckResult::Healthy);

            // Direct ReadinessRegistry integration via `register_database_readiness_probe`.
            let lifecycle = std::sync::Arc::new(svrkit_runtime::Lifecycle::default());
            let registry = svrkit_runtime::ReadinessRegistry::new(lifecycle.signal());
            svrkit_postgres::register_database_readiness_probe(
                &registry,
                svrkit_runtime::ProbeSpec::critical("primary-pg", Duration::from_secs(2)),
                role_pool.clone(),
                readiness_cfg.clone(),
            )
            .expect("register postgres readiness probe");
            assert!(registry.refresh_all().await.public.ready);

            // 3. Migration checksum drift fails readiness with SchemaMismatch.
            let mut wrong_expected = expected.clone();
            wrong_expected[1].checksum = vec![0xFF];
            let drift_cfg = ReadinessCheckConfig::new()
                .with_role_policy(policy.clone())
                .with_migrations(ledger_tbl.clone(), wrong_expected);
            assert!(matches!(
                check_database_readiness(&role_pool, &drift_cfg).await,
                Err(PgError::SchemaMismatch(MigrationDrift::ChecksumMismatch {
                    version: 2
                }))
            ));
            let drift_probe = database_readiness_probe(role_pool.clone(), drift_cfg);
            assert_eq!(
                drift_probe().await,
                ProbeCheckResult::Failed("postgres_schema_mismatch".to_owned())
            );

            // 4. Granting forbidden UPDATE on append-only table fails role verification.
            admin_pool
                .execute(format!("GRANT UPDATE ON TABLE {idem_tbl} TO {role_name}").as_str())
                .await
                .expect("grant extra UPDATE privilege");
            let mut role_conn2 = role_pool.acquire().await.expect("acquire role conn 2");
            let degraded = verify_runtime_role(&mut role_conn2, &policy)
                .await
                .expect("verify degraded role");
            assert!(!degraded.append_only_tables_ok);
            assert!(!degraded.is_valid());
            assert!(degraded.violations().contains(&"append_only_tables_ok"));
            drop(role_conn2);

            role_pool.close().await;
        };

        result.await;

        drop_schema_cascade(&admin_pool, &schema).await;
        drop_schema_cascade(&admin_pool, &forbidden_schema).await;
        drop_role_if_exists(&admin_pool, &role_name).await;
        admin_pool.close().await;
    })
    .await
    .expect("least_privilege_runtime_role_and_migration_inventory_readiness timed out");
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SampleReceiptPayload {
    status: String,
    amount_minor: i64,
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn idempotency_single_concurrency_replay_conflict_rollback_and_corrupt() {
    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let pool = connect_pool(&url, &PgPoolConfig::hardened(5))
            .await
            .expect("connect pool");
        let schema = ephemeral_name("svrkit_test_idem");

        pool.execute(format!("CREATE SCHEMA {schema}").as_str())
            .await
            .expect("create schema");
        let table = QualifiedTable::new(&schema, "idempotency_receipts").expect("table");
        let store = PgIdempotencyStore::new(table);
        pool.execute(store.schema_ddl().as_str())
            .await
            .expect("create table");

        let scope_a = IdempotencyScope::new("TENANT", "tenant-alpha").expect("scope a");
        let scope_b = IdempotencyScope::new("TENANT", "tenant-beta").expect("scope b");
        let digest_1 = [0x11_u8; 32];
        let digest_2 = [0x22_u8; 32];
        let created_id = Uuid::new_v4();
        let ts = EpochMicros(1_766_592_000_123_456);
        let payload = SampleReceiptPayload {
            status: "CREATED".to_owned(),
            amount_minor: 12_500,
        };

        // 1. Real concurrency test with deterministic pg_locks synchronization (no fragile sleep,
        //    no hang if writer fails before signaling).
        let (locked_tx, locked_rx) = oneshot::channel::<i32>();
        let (commit_tx, commit_rx) = oneshot::channel::<()>();

        let writer_pool = pool.clone();
        let writer_store = store.clone();
        let writer_scope = scope_a.clone();
        let writer_payload = payload.clone();

        let writer = tokio::spawn(async move {
            let mut tx = writer_pool.begin().await.expect("writer begin");
            let holder_pid: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
                .fetch_one(&mut *tx)
                .await
                .expect("writer pid");
            let req = IdempotencyRequest {
                idempotency_key: "cmd-race-001",
                command_digest: digest_1,
                resource_kind: "ORDER",
            };
            let existing = writer_store
                .lock_and_evaluate(&mut tx, &writer_scope, &req)
                .await
                .expect("writer lock_and_evaluate");
            assert_eq!(existing, IdempotencyOutcome::New);
            locked_tx
                .send(holder_pid)
                .expect("notify main that writer holds advisory lock");
            timeout(STEP_TIMEOUT, commit_rx)
                .await
                .expect("wait for peer to block timed out")
                .expect("main dropped commit_tx");
            writer_store
                .insert_with_payload(
                    &mut tx,
                    &writer_scope,
                    &req,
                    created_id,
                    ts,
                    &writer_payload,
                )
                .await
                .expect("writer insert");
            tx.commit().await.expect("writer commit");
        });

        let holder_pid = timeout(STEP_TIMEOUT, locked_rx)
            .await
            .expect("timed out waiting for writer lock")
            .expect("writer exited before acquiring lock");

        let peer_pool = pool.clone();
        let peer_store = store.clone();
        let peer_scope = scope_a.clone();
        let peer = tokio::spawn(async move {
            let mut tx = peer_pool.begin().await.expect("peer begin");
            let req = IdempotencyRequest {
                idempotency_key: "cmd-race-001",
                command_digest: digest_1,
                resource_kind: "ORDER",
            };
            let replayed: IdempotencyOutcome<(Uuid, SampleReceiptPayload)> = peer_store
                .lock_and_replay_payload(&mut tx, &peer_scope, &req)
                .await
                .expect("peer lock_and_replay_payload");
            tx.commit().await.expect("peer commit");
            replayed
        });

        // Confirm directly via pg_catalog.pg_locks that peer is actually blocked on writer's lock.
        wait_for_blocked_advisory_waiter(&pool, holder_pid).await;
        commit_tx
            .send(())
            .expect("signal writer to insert and commit");

        timeout(STEP_TIMEOUT, writer)
            .await
            .expect("writer join timed out")
            .expect("writer task");
        let replayed = timeout(STEP_TIMEOUT, peer)
            .await
            .expect("peer join timed out")
            .expect("peer task");
        assert_eq!(replayed, IdempotencyOutcome::Replay((created_id, payload.clone())));

        // 2. Digest mismatch -> non-error IdempotencyOutcome::Mismatch.
        let mut tx_conflict = pool.begin().await.expect("begin conflict tx");
        let conflict_outcome = store
            .lock_and_evaluate(
                &mut tx_conflict,
                &scope_a,
                &IdempotencyRequest {
                    idempotency_key: "cmd-race-001",
                    command_digest: digest_2,
                    resource_kind: "ORDER",
                },
            )
            .await
            .expect("different digest must return non-error Mismatch");
        assert_eq!(conflict_outcome, IdempotencyOutcome::Mismatch);
        tx_conflict.rollback().await.expect("rollback conflict tx");

        // 3. Cross-scope isolation: scope_b and GLOBAL do not collide with scope_a.
        for other_scope in [&scope_b, &IdempotencyScope::GLOBAL] {
            let mut tx = pool.begin().await.expect("begin other scope tx");
            let req = IdempotencyRequest {
                idempotency_key: "cmd-race-001",
                command_digest: digest_2,
                resource_kind: "ORDER",
            };
            assert_eq!(
                store
                    .lock_and_evaluate(&mut tx, other_scope, &req)
                    .await
                    .expect("other scope fresh"),
                IdempotencyOutcome::New
            );
            store
                .insert(
                    &mut tx,
                    other_scope,
                    &NewIdempotencyReceipt {
                        request: req,
                        resource_id: Uuid::new_v4(),
                        created_at: ts,
                        receipt_payload: None,
                    },
                )
                .await
                .expect("insert other scope");
            tx.commit().await.expect("commit other scope");
        }

        // 4. Rollback path: rolled-back insert leaves key fresh for next transaction.
        let rb_req = IdempotencyRequest {
            idempotency_key: "cmd-rollback-001",
            command_digest: digest_1,
            resource_kind: "ORDER",
        };
        let mut tx_rb = pool.begin().await.expect("begin rb tx");
        assert_eq!(
            store
                .lock_and_evaluate(&mut tx_rb, &scope_a, &rb_req)
                .await
                .expect("rb fresh"),
            IdempotencyOutcome::New
        );
        store
            .insert(
                &mut tx_rb,
                &scope_a,
                &NewIdempotencyReceipt {
                    request: rb_req,
                    resource_id: Uuid::new_v4(),
                    created_at: ts,
                    receipt_payload: None,
                },
            )
            .await
            .expect("insert before rollback");
        tx_rb.rollback().await.expect("rollback tx");

        let final_id = Uuid::new_v4();
        let mut tx_after_rb = pool.begin().await.expect("begin after rb");
        assert_eq!(
            store
                .lock_and_evaluate(&mut tx_after_rb, &scope_a, &rb_req)
                .await
                .expect("must be fresh after rollback"),
            IdempotencyOutcome::New
        );
        store
            .insert(
                &mut tx_after_rb,
                &scope_a,
                &NewIdempotencyReceipt {
                    request: rb_req,
                    resource_id: final_id,
                    created_at: ts,
                    receipt_payload: None,
                },
            )
            .await
            .expect("insert after rollback");
        tx_after_rb.commit().await.expect("commit after rollback");

        // 5. load_payloads_by_resource returns typed payload for scope_a.
        let loaded: Vec<(String, SampleReceiptPayload)> = store
            .load_payloads_by_resource(&pool, "TENANT", "ORDER", created_id)
            .await
            .expect("load payloads");
        assert_eq!(loaded, vec![("tenant-alpha".to_owned(), payload)]);

        // 6. Corrupt persisted row (nil UUID) fails closed as DataIntegrityError (Permanent).
        sqlx::query(&format!(
            "INSERT INTO {} (scope_kind, scope_key, idempotency_key, command_digest, resource_kind, resource_id, created_at) \
             VALUES ('TENANT', 'tenant-alpha', 'cmd-corrupt-nil', $1, 'ORDER', '00000000-0000-0000-0000-000000000000'::uuid, $2)",
            store.table()
        ))
        .bind(digest_1.as_slice())
        .bind(svrkit_postgres::PgTimestamp::new(ts))
        .execute(&pool)
        .await
        .expect("seed corrupt nil uuid row");

        let mut tx_corrupt = pool.begin().await.expect("begin corrupt tx");
        let corrupt_err = store
            .lock_and_evaluate(
                &mut tx_corrupt,
                &scope_a,
                &IdempotencyRequest {
                    idempotency_key: "cmd-corrupt-nil",
                    command_digest: digest_1,
                    resource_kind: "ORDER",
                },
            )
            .await
            .expect_err("nil uuid row must fail as Corrupt");
        assert!(matches!(corrupt_err, PgIdempotencyError::Corrupt(_)));
        assert_eq!(corrupt_err.retry_class(), RetryClass::Permanent);
        tx_corrupt.rollback().await.expect("rollback corrupt tx");

        drop_schema_cascade(&pool, &schema).await;
        pool.close().await;
    })
    .await
    .expect("idempotency_single_concurrency_replay_conflict_rollback_and_corrupt timed out");
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn idempotency_batch_unnest_and_opposite_order_concurrent_deadlock_freedom() {
    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let pool = connect_pool(&url, &PgPoolConfig::hardened(6))
            .await
            .expect("connect pool");
        let schema = ephemeral_name("svrkit_test_batch");

        pool.execute(format!("CREATE SCHEMA {schema}").as_str())
            .await
            .expect("create schema");
        let table = QualifiedTable::new(&schema, "idempotency_receipts").expect("table");
        let store = PgIdempotencyStore::new(table).with_batch_chunk_size(2);
        pool.execute(store.schema_ddl().as_str())
            .await
            .expect("create table");

        let scope = IdempotencyScope::new("LEDGER", "book-01").expect("scope");
        let ts = EpochMicros(1_766_592_100_000_000);
        let ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let digests = [[0x01_u8; 32], [0x02_u8; 32], [0x03_u8; 32]];

        // 1. Insert 3 receipts across 2 chunks (chunk_size = 2), including optional JSONB payload
        //    in deliberately unsorted caller order to verify ROWS FROM(pg_catalog.unnest(...)) & PK ordering.
        let mut tx = pool.begin().await.expect("begin batch insert");
        let batch_receipts = vec![
            NewIdempotencyReceipt {
                request: IdempotencyRequest {
                    idempotency_key: "b-3",
                    command_digest: digests[2],
                    resource_kind: "LINE",
                },
                resource_id: ids[2],
                created_at: ts,
                receipt_payload: Some(serde_json::json!({"seq": 3})),
            },
            NewIdempotencyReceipt {
                request: IdempotencyRequest {
                    idempotency_key: "b-1",
                    command_digest: digests[0],
                    resource_kind: "LINE",
                },
                resource_id: ids[0],
                created_at: ts,
                receipt_payload: Some(serde_json::json!({"seq": 1})),
            },
            NewIdempotencyReceipt {
                request: IdempotencyRequest {
                    idempotency_key: "b-2",
                    command_digest: digests[1],
                    resource_kind: "LINE",
                },
                resource_id: ids[1],
                created_at: ts,
                receipt_payload: None,
            },
        ];
        store
            .insert_batch(&mut tx, &scope, &batch_receipts)
            .await
            .expect("insert_batch");
        tx.commit().await.expect("commit batch insert");

        // 2. Mixed batch replay preserves exact caller ordering and distinguishes hit vs fresh.
        let mut tx_replay = pool.begin().await.expect("begin batch replay");
        let mixed = [
            IdempotencyRequest {
                idempotency_key: "b-3",
                command_digest: digests[2],
                resource_kind: "LINE",
            },
            IdempotencyRequest {
                idempotency_key: "b-fresh",
                command_digest: [0x04; 32],
                resource_kind: "LINE",
            },
            IdempotencyRequest {
                idempotency_key: "b-1",
                command_digest: digests[0],
                resource_kind: "LINE",
            },
        ];
        let replayed = store
            .lock_and_replay_batch(&mut tx_replay, &scope, &mixed)
            .await
            .expect("lock_and_replay_batch");
        assert_eq!(replayed.len(), 3);
        let IdempotencyOutcome::Replay(ref r0) = replayed[0] else {
            panic!("expected Replay for item 0");
        };
        assert_eq!(r0.resource_id, ids[2]);
        assert_eq!(r0.receipt_payload.as_ref(), Some(&serde_json::json!({"seq": 3})));
        assert_eq!(replayed[1], IdempotencyOutcome::New);
        let IdempotencyOutcome::Replay(ref r2) = replayed[2] else {
            panic!("expected Replay for item 2");
        };
        assert_eq!(r2.resource_id, ids[0]);
        tx_replay.commit().await.expect("commit batch replay");

        // 3. Opposite-order concurrent batch lock + multi-chunk insert (6 keys / chunk_size 2 = 3 chunks)
        //    must acquire globally consistent lock_id order and never deadlock.
        for round in 0..5_u8 {
            let keys: Vec<String> = (0..6).map(|i| format!("race-{round}-k{i}")).collect();
            let dig = [round.wrapping_add(0x40); 32];
            let barrier = Arc::new(Barrier::new(2));

            let run_worker = |reverse: bool| {
                let pool = pool.clone();
                let store = store.clone();
                let scope = scope.clone();
                let barrier = Arc::clone(&barrier);
                let mut worker_keys = keys.clone();
                if reverse {
                    worker_keys.reverse();
                }
                tokio::spawn(async move {
                    timeout(STEP_TIMEOUT, barrier.wait())
                        .await
                        .expect("worker barrier timed out");
                    let mut tx = pool.begin().await.expect("worker begin");
                    let reqs: Vec<IdempotencyRequest<'_>> = worker_keys
                        .iter()
                        .map(|k| IdempotencyRequest {
                            idempotency_key: k.as_str(),
                            command_digest: dig,
                            resource_kind: "ENTRY",
                        })
                        .collect();
                    let res = store
                        .lock_and_replay_batch(&mut tx, &scope, &reqs)
                        .await
                        .expect("no deadlock on overlapping multi-chunk batch lock");
                    let mut inserted = 0usize;
                    let to_insert: Vec<NewIdempotencyReceipt<'_>> = reqs
                        .iter()
                        .zip(res.iter())
                        .filter_map(|(req, hit)| {
                            if matches!(hit, IdempotencyOutcome::New) {
                                inserted += 1;
                                Some(NewIdempotencyReceipt {
                                    request: *req,
                                    resource_id: Uuid::new_v4(),
                                    created_at: ts,
                                    receipt_payload: None,
                                })
                            } else {
                                None
                            }
                        })
                        .collect();
                    if !to_insert.is_empty() {
                        store
                            .insert_batch(&mut tx, &scope, &to_insert)
                            .await
                            .expect("worker multi-chunk insert_batch");
                    }
                    tx.commit().await.expect("worker commit");
                    inserted
                })
            };

            let (a, b) = tokio::join!(run_worker(false), run_worker(true));
            let inserted_a = a.expect("task a");
            let inserted_b = b.expect("task b");
            assert_eq!(
                inserted_a + inserted_b,
                6,
                "exactly 6 total rows inserted across both racing workers (one inserts all 6 across 3 chunks, peer replays all 6)"
            );
        }

        drop_schema_cascade(&pool, &schema).await;
        pool.close().await;
    })
    .await
    .expect("idempotency_batch_unnest_and_opposite_order_concurrent_deadlock_freedom timed out");
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn tx_retry_real_serialization_failure_and_permanent_non_retry() {
    timeout(TEST_TIMEOUT, async {
        let url = test_pg_url();
        let cfg = PgPoolConfig::hardened(4).with_session(
            PgSessionConfig::hardened()
                .with_lock_timeout(Some(Duration::from_millis(100)))
                .with_statement_timeout(Some(Duration::from_secs(5))),
        );
        let pool = connect_pool(&url, &cfg).await.expect("connect pool");
        let schema = ephemeral_name("svrkit_test_retry");

        pool.execute(format!("CREATE SCHEMA {schema}").as_str())
            .await
            .expect("create schema");
        pool.execute(
            format!(
                "CREATE TABLE {schema}.counters (id int PRIMARY KEY, val int NOT NULL); \
                 INSERT INTO {schema}.counters (id, val) VALUES (1, 0);"
            )
            .as_str(),
        )
        .await
        .expect("seed counters");

        // 1. Two concurrent SERIALIZABLE transactions increment the same counter row:
        //    both read initial value simultaneously -> one hits PG 40001 -> retries full tx -> final val = 2.
        let barrier = Arc::new(Barrier::new(2));
        let total_attempts = Arc::new(AtomicU32::new(0));
        let policy = TxRetryPolicy::default()
            .with_max_attempts(6)
            .with_backoff(Duration::from_millis(10), Duration::from_millis(50))
            .with_isolation(TxIsolation::Serializable);

        let spawn_inc = || {
            let pool = pool.clone();
            let schema = schema.clone();
            let barrier = Arc::clone(&barrier);
            let attempts_counter = Arc::clone(&total_attempts);
            tokio::spawn(async move {
                let local_attempt = Arc::new(AtomicU32::new(0));
                retry_idempotent_tx(&pool, policy, move |tx| {
                    let schema = schema.clone();
                    let barrier = Arc::clone(&barrier);
                    let local_attempt = Arc::clone(&local_attempt);
                    let attempts_counter = Arc::clone(&attempts_counter);
                    Box::pin(async move {
                        let n = local_attempt.fetch_add(1, Ordering::SeqCst) + 1;
                        attempts_counter.fetch_add(1, Ordering::SeqCst);
                        let cur: i32 = sqlx::query_scalar(&format!(
                            "SELECT val FROM {schema}.counters WHERE id = 1"
                        ))
                        .fetch_one(&mut **tx)
                        .await?;
                        if n == 1 {
                            timeout(STEP_TIMEOUT, barrier.wait())
                                .await
                                .expect("serializable barrier timed out");
                        }
                        sqlx::query(&format!(
                            "UPDATE {schema}.counters SET val = $1 WHERE id = 1"
                        ))
                        .bind(cur + 1)
                        .execute(&mut **tx)
                        .await?;
                        Ok::<_, sqlx::Error>(cur + 1)
                    })
                })
                .await
                .expect("serializable retry must succeed")
            })
        };

        let (r1, r2) = tokio::join!(spawn_inc(), spawn_inc());
        r1.expect("inc 1");
        r2.expect("inc 2");

        let final_val: i32 =
            sqlx::query_scalar(&format!("SELECT val FROM {schema}.counters WHERE id = 1"))
                .fetch_one(&pool)
                .await
                .expect("read final val");
        assert_eq!(final_val, 2);
        assert!(
            total_attempts.load(Ordering::SeqCst) >= 3,
            "at least one transaction must have retried on PG 40001"
        );

        // 2. Permanent error (23505 unique violation) NEVER retries even under Idempotent.
        let dup_err =
            retry_idempotent_tx(&pool, TxRetryPolicy::default().with_max_attempts(4), |tx| {
                let schema = schema.clone();
                Box::pin(async move {
                    sqlx::query(&format!(
                        "INSERT INTO {schema}.counters (id, val) VALUES (1, 999)"
                    ))
                    .execute(&mut **tx)
                    .await?;
                    Ok::<_, sqlx::Error>(())
                })
            })
            .await
            .expect_err("duplicate key must fail permanently");
        assert_eq!(dup_err.attempts(), 1);
        assert_eq!(dup_err.retry_class(), RetryClass::Permanent);

        // 3. NonReplayable NEVER retries even on transient lock_timeout (55P03).
        let lock_id: i64 = (Uuid::new_v4().as_u128() as i64) | 1;
        let mut holder = pool.begin().await.expect("begin holder");
        sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
            .bind(lock_id)
            .execute(&mut *holder)
            .await
            .expect("acquire lock");

        let non_replay_err = retry_transaction(
            &pool,
            TxReplayability::NonReplayable,
            TxRetryPolicy::default().with_max_attempts(4),
            |tx| {
                Box::pin(async move {
                    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
                        .bind(lock_id)
                        .execute(&mut **tx)
                        .await?;
                    Ok::<_, sqlx::Error>(())
                })
            },
        )
        .await
        .expect_err("NonReplayable must fail on first attempt");
        assert_eq!(non_replay_err.attempts(), 1);
        assert!(matches!(
            non_replay_err,
            TxRetryError::Operation {
                class: RetryClass::Transient,
                ..
            }
        ));
        holder.rollback().await.expect("rollback holder");

        // 4. retry_read_only_tx enforces READ ONLY at PostgreSQL level (INSERT fails with 25006 Permanent).
        let ro_err =
            retry_read_only_tx(&pool, TxRetryPolicy::default().with_max_attempts(3), |tx| {
                let schema = schema.clone();
                Box::pin(async move {
                    sqlx::query(&format!(
                        "INSERT INTO {schema}.counters (id, val) VALUES (2, 1)"
                    ))
                    .execute(&mut **tx)
                    .await?;
                    Ok::<_, sqlx::Error>(())
                })
            })
            .await
            .expect_err("READ ONLY tx must reject INSERT");
        assert_eq!(ro_err.attempts(), 1);
        assert_eq!(ro_err.retry_class(), RetryClass::Permanent);

        drop_schema_cascade(&pool, &schema).await;
        pool.close().await;
    })
    .await
    .expect("tx_retry_real_serialization_failure_and_permanent_non_retry timed out");
}

#[cfg(all(feature = "iam-identity", feature = "iam-access"))]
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
    use svrkit_iam::{Principal, PrincipalId, PrincipalKind, PrincipalSource};
    use svrkit_postgres::{NewPgSession, PgIamError, PgIamStore, PgRefreshOutcome};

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
            let grants = [Grant {
                source: GrantSource::Role("editor"),
                scope: Scope::resource("doc", "doc-1"),
                actions: &["doc.read"],
                revoked: false,
                validity: ValidityWindow::always(),
            }];
            let allow_req = AccessRequest {
                actor: &actor,
                actor_snapshot: PrincipalSnapshot {
                    principal: &actor.id,
                    active: true,
                    revoked: false,
                    grants: &grants,
                },
                target: Scope::resource("doc", "doc-1"),
                action: "doc.read",
                oauth_allowed_actions: None,
                delegation: None,
            };
            let allow_ev =
                evaluate_access(&allow_req, EpochMs::from_millis(20_000)).expect("allowed");
            let allow_rec = AuthzAuditRecord::from_access_allow(
                &allow_ev,
                EpochMs::from_millis(20_000),
                Some("corr-allow"),
            );

            let deny_req = AccessRequest {
                action: "doc.delete",
                ..allow_req
            };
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

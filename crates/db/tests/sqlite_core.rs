#![cfg(feature = "sqlite")]
//! Real SQLite engine integration tests for `svrkit-db::sqlite` (run automatically with zero
//! external dependencies):
//! - Concurrent reader + writer stress on isolated `:memory:` shared-cache and `tempfile` WAL
//! - `acquire_timeout` enforcement and read-only (`PRAGMA query_only = ON`) enforcement
//! - URI query-parameter preservation (`file:...?mode=rwc&cache=shared`, `mode=rw`)
//! - Schema migrations & SHA-256 tamper detection
//! - Principal-scoped `idempotent_write_tx` replay, mismatch, isolation, and TTL purge

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::Executor as _;
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    Clock as _, EpochMs, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotentExecution, IdempotentTxConfig, NamespacedMigration, PrincipalId,
};
use svrkit_db::sqlite::{
    IdempotentTxRequest, SqliteError, SqlitePoolConfig, SqlitePoolHandle, SqliteSynchronous,
    SqliteTxEnv as _, apply_migrations, idempotency_migration, idempotent_write_tx,
    purge_expired_idempotency_receipts,
};
use tempfile::tempdir;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct OrderCmd {
    amount_cents: i64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct OrderReceipt {
    order_seq: u32,
}

#[tokio::test]
async fn in_memory_concurrent_readers_and_writers_never_deadlock()
-> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.max_read_connections = 4;
    cfg.acquire_timeout = Duration::from_secs(3);
    cfg.busy_timeout = Duration::from_secs(3);
    let pool = SqlitePoolHandle::connect(cfg).await?;

    assert!(pool.is_in_memory());
    assert!(pool.effective_uri().contains("mode=memory"));
    assert!(pool.effective_uri().contains("cache=shared"));
    pool.ping().await?;

    let mig = NamespacedMigration::new(
        1,
        "create_items",
        "CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER NOT NULL);",
    );
    apply_migrations(&pool, &[mig]).await?;

    // Seed initial row.
    {
        let mut tx = pool.begin().await?;
        sqlx::query("INSERT INTO items (id, val) VALUES (1, 100)")
            .execute(tx.conn())
            .await?;
        tx.commit().await?;
    }

    // Prove zero self-deadlock: hold an open writer transaction AND acquire a reader transaction
    // concurrently in the same task!
    {
        let writer_tx = pool.begin().await?;
        let mut reader_tx = pool.begin_read().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
            .fetch_one(reader_tx.conn())
            .await?;
        assert_eq!(count, 1);

        // Reader pool enforces PRAGMA query_only = ON (writes fail).
        let write_on_reader = sqlx::query("INSERT INTO items (id, val) VALUES (999, 1)")
            .execute(reader_tx.conn())
            .await;
        assert!(write_on_reader.is_err());

        reader_tx.rollback().await?;
        writer_tx.rollback().await?;
    }

    // Concurrent stress: 4 reader tasks + 2 writer tasks running concurrently with tight timeout.
    let stress = tokio::time::timeout(Duration::from_secs(10), async {
        let mut handles = Vec::new();
        for w in 0..2_i64 {
            let p = pool.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..25_i64 {
                    let id = 10 + w * 100 + i;
                    let mut tx = p.begin().await?;
                    sqlx::query("INSERT INTO items (id, val) VALUES (?1, ?2)")
                        .bind(id)
                        .bind(i)
                        .execute(tx.conn())
                        .await?;
                    tx.commit().await?;
                }
                Ok::<(), SqliteError>(())
            }));
        }
        for _ in 0..4 {
            let p = pool.clone();
            handles.push(tokio::spawn(async move {
                for _ in 0..40 {
                    let mut tx = p.begin_read().await?;
                    let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
                        .fetch_one(tx.conn())
                        .await?;
                    assert!(cnt >= 1);
                    tx.rollback().await?;
                }
                Ok::<(), SqliteError>(())
            }));
        }
        for h in handles {
            match h.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(format!("task failed: {err}")),
                Err(join_err) => return Err(format!("task panicked: {join_err}")),
            }
        }
        Ok::<(), String>(())
    })
    .await;

    assert!(stress.is_ok(), "concurrent :memory: stress timed out");
    if let Ok(inner) = stress {
        inner.map_err(std::io::Error::other)?;
    }

    let mut read_tx = pool.begin_read().await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
        .fetch_one(read_tx.conn())
        .await?;
    assert_eq!(total, 51);
    read_tx.rollback().await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn tempfile_wal_concurrent_stress_and_acquire_timeout_work()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("wal_stress.sqlite");
    let mut cfg = SqlitePoolConfig::file(&db_path);
    cfg.max_read_connections = 4;
    cfg.acquire_timeout = Duration::from_millis(250);
    cfg.busy_timeout = Duration::from_secs(3);
    cfg.synchronous = SqliteSynchronous::Normal;
    let pool = SqlitePoolHandle::connect(cfg).await?;

    assert!(!pool.is_in_memory());
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode;")
        .fetch_one(pool.writer_pool())
        .await?;
    assert!(mode.eq_ignore_ascii_case("wal"));

    apply_migrations(
        &pool,
        &[NamespacedMigration::new(
            1,
            "create_events",
            "CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL);",
        )],
    )
    .await?;

    // Verify acquire_timeout is wired onto the writer pool: holding the 1 writer connection
    // causes a second begin() to time out quickly instead of hanging for sqlx's 30s default.
    {
        let held_writer = pool.begin().await?;
        let started = std::time::Instant::now();
        let res = pool.begin().await;
        let elapsed = started.elapsed();
        assert!(matches!(
            res,
            Err(SqliteError::Database(sqlx::Error::PoolTimedOut))
        ));
        assert!(
            elapsed < Duration::from_secs(2),
            "acquire_timeout was not wired: waited {elapsed:?}"
        );
        held_writer.rollback().await?;
    }

    // WAL concurrent read + write stress (writer writes while 4 readers read concurrently).
    let mut handles = Vec::new();
    {
        let p = pool.clone();
        handles.push(tokio::spawn(async move {
            for i in 0..40_i64 {
                let mut tx = p.begin().await?;
                sqlx::query("INSERT INTO events (body) VALUES (?1)")
                    .bind(format!("ev-{i}"))
                    .execute(tx.conn())
                    .await?;
                tx.commit().await?;
            }
            Ok::<(), SqliteError>(())
        }));
    }
    for _ in 0..4 {
        let p = pool.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..50 {
                let mut tx = p.begin_read().await?;
                let _cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
                    .fetch_one(tx.conn())
                    .await?;
                tx.rollback().await?;
            }
            Ok::<(), SqliteError>(())
        }));
    }
    for h in handles {
        h.await??;
    }

    let mut read_tx = pool.begin_read().await?;
    let final_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(read_tx.conn())
        .await?;
    assert_eq!(final_count, 40);
    read_tx.rollback().await?;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn uri_query_parameters_are_preserved_and_validated() -> Result<(), Box<dyn std::error::Error>>
{
    let dir = tempdir()?;
    let db_path = dir.path().join("uri_params.sqlite");
    let uri = format!("file:{}?mode=rwc&cache=shared", db_path.display());

    let pool = SqlitePoolHandle::connect(SqlitePoolConfig::new(uri)).await?;
    assert!(pool.effective_uri().contains("mode=rwc"));
    assert!(pool.effective_uri().contains("cache=shared"));

    let mut tx = pool.begin().await?;
    tx.conn()
        .execute("CREATE TABLE probe (k TEXT PRIMARY KEY)")
        .await?;
    sqlx::query("INSERT INTO probe (k) VALUES ('ok')")
        .execute(tx.conn())
        .await?;
    tx.commit().await?;

    let mut rtx = pool.begin_read().await?;
    let val: String = sqlx::query_scalar("SELECT k FROM probe WHERE k = 'ok'")
        .fetch_one(rtx.conn())
        .await?;
    assert_eq!(val, "ok");
    rtx.rollback().await?;
    pool.close().await;

    // mode=rw MUST NOT create a missing file (proves mode=rw was preserved, not overwritten).
    let missing_path = dir.path().join("does_not_exist.sqlite");
    let rw_uri = format!("file:{}?mode=rw", missing_path.display());
    let missing_res = SqlitePoolHandle::connect(SqlitePoolConfig::new(rw_uri)).await;
    assert!(missing_res.is_err());
    assert!(!missing_path.exists());

    // Disallowed query parameters fail closed before opening SQLite.
    let ro_uri = format!("file:{}?mode=ro", db_path.display());
    assert!(
        SqlitePoolHandle::connect(SqlitePoolConfig::new(ro_uri))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn principal_scoped_idempotency_replay_mismatch_isolation_and_ttl_purge()
-> Result<(), Box<dyn std::error::Error>> {
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;

    let report = apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            NamespacedMigration::new(
                2,
                "create_orders",
                "CREATE TABLE orders (id INTEGER PRIMARY KEY AUTOINCREMENT, amount INTEGER NOT NULL);",
            ),
        ],
    )
    .await?;
    assert_eq!(report.newly_applied, vec![1, 2]);

    // Tampered migration checksum is rejected on subsequent startup.
    let tampered = apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            NamespacedMigration::new(2, "create_orders", "CREATE TABLE orders (id INTEGER);"),
        ],
    )
    .await;
    assert!(matches!(
        tampered,
        Err(SqliteError::MigrationVerification(_))
    ));

    let p1 = PrincipalId::parse("user-alpha")?;
    let p2 = PrincipalId::parse("user-beta")?;
    let key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-order-1")?;
    let cmd_a = OrderCmd { amount_cents: 1500 };
    let cmd_b = OrderCmd { amount_cents: 2500 };

    let mut tx_cfg = IdempotentTxConfig::default();
    tx_cfg.ttl = Duration::from_secs(60);
    let req1 = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_a,
    )
    .with_idempotency_key(Some(&key))
    .with_config(tx_cfg);

    let mut runs = 0_u32;
    let exec1 = idempotent_write_tx(&pool, &req1, async |tx| {
        runs += 1;
        sqlx::query("INSERT INTO orders (amount) VALUES (?1)")
            .bind(cmd_a.amount_cents)
            .execute(tx.conn())
            .await
            .map_err(SqliteError::Database)?;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: runs },
        ))
    })
    .await?;
    assert_eq!(
        exec1,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 1 }
        ))
    );
    assert_eq!(runs, 1);

    // Same principal + key + payload -> Replayed without running closure again.
    let exec2 = idempotent_write_tx(&pool, &req1, async |_tx| {
        runs += 1;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: runs },
        ))
    })
    .await?;
    assert_eq!(
        exec2,
        IdempotentExecution::Replayed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 1 }
        ))
    );
    assert_eq!(runs, 1);

    // Same principal + key + different payload -> Mismatch.
    let req_mismatch = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_b,
    )
    .with_idempotency_key(Some(&key));
    let exec_mismatch = idempotent_write_tx(&pool, &req_mismatch, async |_tx| {
        runs += 1;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 99 },
        ))
    })
    .await?;
    assert_eq!(exec_mismatch, IdempotentExecution::Mismatch);
    assert_eq!(runs, 1);

    // Different principal + same key -> strictly isolated, executes cleanly!
    let req_p2 = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p2),
        "orders.create",
        &cmd_b,
    )
    .with_idempotency_key(Some(&key))
    .with_config(tx_cfg);
    let exec_p2 = idempotent_write_tx(&pool, &req_p2, async |tx| {
        runs += 1;
        sqlx::query("INSERT INTO orders (amount) VALUES (?1)")
            .bind(cmd_b.amount_cents)
            .execute(tx.conn())
            .await
            .map_err(SqliteError::Database)?;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: runs },
        ))
    })
    .await?;
    assert_eq!(
        exec_p2,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 2 }
        ))
    );

    // Advance clock past TTL and purge expired receipts.
    let _ = clock.advance(Duration::from_secs(120));
    let mut tx = pool.begin().await?;
    let purged = purge_expired_idempotency_receipts(tx.conn(), clock.now_ms(), 100).await?;
    tx.commit().await?;
    assert_eq!(purged, 2);

    // After expiry & purge, the same key executes fresh again.
    let exec_after_ttl = idempotent_write_tx(&pool, &req1, async |_tx| {
        runs += 1;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: runs },
        ))
    })
    .await?;
    assert_eq!(
        exec_after_ttl,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 3 }
        ))
    );

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn cancellation_safety_and_reader_acquire_timeout_work()
-> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.max_read_connections = 1;
    cfg.acquire_timeout = Duration::from_millis(150);
    cfg.busy_timeout = Duration::from_secs(2);
    let pool = SqlitePoolHandle::connect(cfg).await?;

    apply_migrations(
        &pool,
        &[NamespacedMigration::new(
            1,
            "create_cancel_probe",
            "CREATE TABLE cancel_probe (id INTEGER PRIMARY KEY);",
        )],
    )
    .await?;

    // Verify acquire_timeout is ALSO wired onto the reader pool!
    {
        let held_reader = pool.begin_read().await?;
        let started = std::time::Instant::now();
        let res = pool.begin_read().await;
        let elapsed = started.elapsed();
        assert!(matches!(
            res,
            Err(SqliteError::Database(sqlx::Error::PoolTimedOut))
        ));
        assert!(
            elapsed < Duration::from_secs(2),
            "reader acquire_timeout was not wired: waited {elapsed:?}"
        );
        held_reader.rollback().await?;
    }

    // Cancel an in-flight writer transaction mid-await (uncommitted write dropped) and confirm
    // rollback happens cleanly without poisoning the writer or reader pool.
    {
        let p = pool.clone();
        let fut = async move {
            let mut tx = p.begin().await?;
            sqlx::query("INSERT INTO cancel_probe (id) VALUES (42)")
                .execute(tx.conn())
                .await?;
            tokio::time::sleep(Duration::from_secs(60)).await;
            tx.commit().await
        };
        assert!(
            tokio::time::timeout(Duration::from_millis(40), fut)
                .await
                .is_err()
        );
    }

    // Pool recovers immediately and uncommitted row 42 was rolled back.
    let mut rtx = pool.begin_read().await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cancel_probe")
        .fetch_one(rtx.conn())
        .await?;
    assert_eq!(count, 0);
    rtx.rollback().await?;

    let mut wtx = pool.begin().await?;
    sqlx::query("INSERT INTO cancel_probe (id) VALUES (7)")
        .execute(wtx.conn())
        .await?;
    wtx.commit().await?;

    let mut rtx2 = pool.begin_read().await?;
    let count2: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM cancel_probe")
        .fetch_one(rtx2.conn())
        .await?;
    assert_eq!(count2, 1);
    rtx2.rollback().await?;

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn namespaced_migrations_allow_orthogonal_versions_and_fail_closed_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory()).await?;

    // 1. Apply initial app migration v1.
    let m_app_1 = NamespacedMigration::new(
        1,
        "initial_items",
        "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY);",
    );
    let init_report = apply_migrations(&pool, std::slice::from_ref(&m_app_1)).await?;
    assert_eq!(init_report.previously_applied, 0);
    assert_eq!(init_report.newly_applied, vec![1]);

    // 2. Apply migrations across 3 orthogonal namespaces all using version=1 + app version=2!
    let m_app_2 = NamespacedMigration::new(
        2,
        "add_users",
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);",
    );
    let m_ext_a = NamespacedMigration::namespaced(
        "ext_alpha",
        1,
        "alpha_v1",
        "CREATE TABLE alpha_events (id INTEGER PRIMARY KEY);",
    );
    let m_ext_b = NamespacedMigration::namespaced(
        "ext_beta",
        1,
        "beta_v1",
        "CREATE TABLE beta_events (id INTEGER PRIMARY KEY);",
    );

    let report = apply_migrations(&pool, &[m_app_1.clone(), m_app_2, m_ext_a, m_ext_b]).await?;
    assert_eq!(report.previously_applied, 1);
    assert_eq!(report.newly_applied, vec![2, 1, 1]);
    assert_eq!(
        report.newly_applied_entries,
        vec![
            ("app".to_owned(), 2),
            ("ext_alpha".to_owned(), 1),
            ("ext_beta".to_owned(), 1),
        ]
    );

    // 3. Unique violation helper + checked integer decoding fail-closed to 500 corrupt_fact.
    let mut tx = pool.begin().await?;
    sqlx::query("INSERT INTO users (id, email) VALUES (1, 'a@example.com')")
        .execute(tx.conn())
        .await?;
    let dup_err = sqlx::query("INSERT INTO users (id, email) VALUES (2, 'a@example.com')")
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)
        .expect_err("duplicate email must violate UNIQUE");
    assert!(dup_err.is_unique_violation());
    let app_err = dup_err.on_unique_violation(|| {
        svrkit_core::ApplicationError::conflict("EMAIL_TAKEN", "Email already registered")
    });
    assert_eq!(app_err.code(), "EMAIL_TAKEN");
    tx.rollback().await?;

    let neg_err = svrkit_db::sqlite::decode_checked_int::<u64>("users", "balance", -5)
        .expect_err("negative u64 must fail closed");
    assert!(matches!(neg_err, SqliteError::DataIntegrity(_)));
    let app_corrupt = svrkit_core::ApplicationError::from(neg_err);
    assert!(app_corrupt.is_corrupt_fact());

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_idempotent_write_tx_canonicalizes_hashmap_across_insertion_order()
-> Result<(), Box<dyn std::error::Error>> {
    use std::collections::HashMap;

    #[derive(Serialize)]
    struct TaggedOrderCmd {
        sku: String,
        amount_cents: i64,
        tags: HashMap<String, String>,
    }

    let clock = EpochClock::fixed(EpochMs::from_millis(1_735_000_000_000));
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;
    let _ = apply_migrations(&pool, &[idempotency_migration(1)]).await?;

    let p1 = PrincipalId::parse("user-canonical")?;
    let key_map = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-hashmap-1")?;

    let mut tags_a = HashMap::new();
    for i in 0..16 {
        tags_a.insert(format!("k{i:02}"), format!("v{i:02}"));
    }
    let mut tags_b = HashMap::new();
    for i in (0..16).rev() {
        tags_b.insert(format!("k{i:02}"), format!("v{i:02}"));
    }

    let cmd_a = TaggedOrderCmd {
        sku: "SKU-HASH".into(),
        amount_cents: 500,
        tags: tags_a,
    };
    let cmd_b = TaggedOrderCmd {
        sku: "SKU-HASH".into(),
        amount_cents: 500,
        tags: tags_b,
    };

    let req_a = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_a,
    )
    .with_idempotency_key(Some(&key_map));
    let req_b = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_b,
    )
    .with_idempotency_key(Some(&key_map));

    let exec_a = idempotent_write_tx(&pool, &req_a, async |_tx| {
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 7 },
        ))
    })
    .await?;
    assert_eq!(
        exec_a,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 7 }
        ))
    );

    // Semantically identical HashMap built in reverse order must deterministically replay.
    let exec_b = idempotent_write_tx(&pool, &req_b, async |_tx| {
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 99 },
        ))
    })
    .await?;
    assert_eq!(
        exec_b,
        IdempotentExecution::Replayed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 7 }
        ))
    );

    // Different payload under the same key must deterministically mismatch.
    let mut tags_diff = HashMap::new();
    tags_diff.insert("alpha".to_owned(), "2".to_owned());
    let cmd_diff = TaggedOrderCmd {
        sku: "SKU-HASH".to_owned(),
        amount_cents: 500,
        tags: tags_diff,
    };
    let req_diff = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_diff,
    )
    .with_idempotency_key(Some(&key_map));
    let exec_diff = idempotent_write_tx(&pool, &req_diff, async |_tx| {
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 101 },
        ))
    })
    .await?;
    assert_eq!(exec_diff, IdempotentExecution::Mismatch);

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_idempotent_write_tx_retries_begin_lock_conflict_and_enforces_receipt_bounds()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("begin_retry.sqlite");
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let mut cfg = SqlitePoolConfig::file(&db_path);
    cfg.clock = clock.clone();
    cfg.busy_timeout = Duration::from_millis(50);
    cfg.acquire_timeout = Duration::from_secs(2);
    let pool = SqlitePoolHandle::connect(cfg).await?;
    apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            NamespacedMigration::new(
                2,
                "create_begin_retry_items",
                "CREATE TABLE begin_retry_items (id INTEGER PRIMARY KEY AUTOINCREMENT, v INTEGER NOT NULL);",
            ),
        ],
    )
    .await?;

    // Open a separate external SQLite connection holding BEGIN IMMEDIATE so the first
    // `pool.begin_with_context` attempt hits SQLITE_BUSY after busy_timeout (50ms), then release
    // the external lock so a subsequent retry inside `idempotent_write_tx` succeeds.
    let mut blocker_cfg = SqlitePoolConfig::file(&db_path);
    blocker_cfg.clock = clock.clone();
    blocker_cfg.busy_timeout = Duration::from_millis(500);
    let blocker_pool = SqlitePoolHandle::connect(blocker_cfg).await?;
    let blocker_tx = blocker_pool.begin().await?;

    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = blocker_tx.rollback().await;
    });

    let p = PrincipalId::parse("user-begin-retry")?;
    let key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-begin-retry-1")?;
    let cmd = OrderCmd { amount_cents: 42 };
    let mut tx_cfg = IdempotentTxConfig::default();
    tx_cfg.max_attempts = 5;
    let req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p),
        "items.create",
        &cmd,
    )
    .with_idempotency_key(Some(&key))
    .with_config(tx_cfg);

    let exec = idempotent_write_tx(&pool, &req, async |tx| {
        sqlx::query("INSERT INTO begin_retry_items (v) VALUES (42)")
            .execute(tx.conn())
            .await
            .map_err(SqliteError::Database)?;
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 1 },
        ))
    })
    .await?;
    releaser.await?;
    assert_eq!(
        exec,
        IdempotentExecution::Executed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 1 }
        ))
    );

    // Unkeyed fast path skips canonical JSON hashing on `None` idempotency key.
    struct FailingSerialize;
    impl Serialize for FailingSerialize {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom(
                "must not serialize when idempotency_key is None",
            ))
        }
    }
    let unkeyed_cmd = FailingSerialize;
    let unkeyed_req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p),
        "items.unkeyed",
        &unkeyed_cmd,
    );
    let unkeyed_exec = idempotent_write_tx(&pool, &unkeyed_req, async |_tx| {
        Ok::<_, SqliteError>(IdempotencyReceipt::new(OrderReceipt { order_seq: 7 }))
    })
    .await?;
    assert_eq!(
        unkeyed_exec,
        IdempotentExecution::Executed(IdempotencyReceipt::new(OrderReceipt { order_seq: 7 }))
    );

    // Out-of-range receipt codes (99, 600) are rejected before persisting (keyed AND unkeyed)
    // and roll back any domain write in the transaction, mapping to 500 Internal.
    for bad_code in [99_u16, 600_u16] {
        let bad_key =
            IdempotencyPolicy::REQUIRED_160_SAFE.parse_key(&format!("idem-bad-code-{bad_code}"))?;
        let bad_req = IdempotentTxRequest::new(
            IdempotencyPrincipal::Authenticated(&p),
            "items.create",
            &cmd,
        )
        .with_idempotency_key(Some(&bad_key));
        let err = idempotent_write_tx(&pool, &bad_req, async |tx| {
            sqlx::query("INSERT INTO begin_retry_items (v) VALUES (999)")
                .execute(tx.conn())
                .await
                .map_err(SqliteError::Database)?;
            Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
                bad_code,
                OrderReceipt { order_seq: 1 },
            ))
        })
        .await
        .expect_err("out-of-range receipt code must be rejected before write");
        assert!(matches!(err, SqliteError::InvalidConfig(_)));
        let app_err = svrkit_core::ApplicationError::from(err);
        assert_eq!(app_err.kind(), svrkit_core::ErrorKind::Internal);
        assert!(app_err.is_internal());

        let unkeyed_bad_req = IdempotentTxRequest::new(
            IdempotencyPrincipal::Authenticated(&p),
            "items.unkeyed_bad",
            &cmd,
        );
        let unkeyed_err = idempotent_write_tx(&pool, &unkeyed_bad_req, async |tx| {
            sqlx::query("INSERT INTO begin_retry_items (v) VALUES (999)")
                .execute(tx.conn())
                .await
                .map_err(SqliteError::Database)?;
            Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
                bad_code,
                OrderReceipt { order_seq: 1 },
            ))
        })
        .await
        .expect_err("unkeyed fast path must also reject out-of-range receipt code");
        assert!(matches!(unkeyed_err, SqliteError::InvalidConfig(_)));
        let unkeyed_app = svrkit_core::ApplicationError::from(unkeyed_err);
        assert_eq!(unkeyed_app.kind(), svrkit_core::ErrorKind::Internal);
        assert!(unkeyed_app.is_internal());
    }

    // Confirm none of the rejected transactions committed their domain writes.
    let mut check_tx = pool.begin_read().await?;
    let leaked_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM begin_retry_items WHERE v = 999")
            .fetch_one(check_tx.conn())
            .await?;
    check_tx.rollback().await?;
    assert_eq!(leaked_rows, 0);

    // Corrupt persisted status_code outside 100..=599 fails closed with DataIntegrity.
    for corrupt_code in [99_i64, 600_i64] {
        let corrupt_key = IdempotencyPolicy::REQUIRED_160_SAFE
            .parse_key(&format!("idem-corrupt-{corrupt_code}"))?;
        let mut wtx = pool.begin().await?;
        let now_ms = clock.now_ms().as_millis();
        sqlx::query(
            "INSERT INTO idempotency_receipts \
                (principal_scope, operation, idempotency_key, request_sha256, status_code, response_body, created_at_ms, expires_at_ms) \
             VALUES (?1, 'items.create', ?2, 'deadbeef', ?3, '{\"order_seq\":1}', ?4, ?5)",
        )
        .bind("principal:user-begin-retry")
        .bind(corrupt_key.as_str())
        .bind(corrupt_code)
        .bind(now_ms)
        .bind(now_ms + 60_000)
        .execute(wtx.conn())
        .await?;
        wtx.commit().await?;

        let read_req = IdempotentTxRequest::new(
            IdempotencyPrincipal::Authenticated(&p),
            "items.create",
            &cmd,
        )
        .with_idempotency_key(Some(&corrupt_key));
        let err = idempotent_write_tx(&pool, &read_req, async |_tx| {
            Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
                201,
                OrderReceipt { order_seq: 1 },
            ))
        })
        .await
        .expect_err("corrupt persisted status_code must fail closed with DataIntegrity");
        assert!(matches!(err, SqliteError::DataIntegrity(_)));
    }

    blocker_pool.close().await;
    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_ping_fails_when_closed_or_writer_closed_and_sub_ms_timeout_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    use svrkit_core::config::{ConfigIssues, ValidateConfig};

    // Sub-millisecond busy_timeout and acquire_timeout must be rejected consistently by both
    // SqlitePoolConfig::validate() and ValidateConfig::validate().
    let mut sub_ms_busy = SqlitePoolConfig::in_memory();
    sub_ms_busy.busy_timeout = Duration::from_nanos(500);
    assert!(sub_ms_busy.validate().is_err());
    let mut issues = ConfigIssues::new();
    ValidateConfig::validate(&sub_ms_busy, &mut issues);
    assert_eq!(issues.len(), 1);

    let mut sub_ms_acquire = SqlitePoolConfig::in_memory();
    sub_ms_acquire.acquire_timeout = Duration::from_nanos(500);
    assert!(sub_ms_acquire.validate().is_err());
    let mut acq_issues = ConfigIssues::new();
    ValidateConfig::validate(&sub_ms_acquire, &mut acq_issues);
    assert_eq!(acq_issues.len(), 1);

    // Dual-pool ping: closing only the writer pool must fail ping()!
    let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory()).await?;
    pool.ping().await?;
    pool.writer_pool().close().await;
    assert!(
        pool.ping().await.is_err(),
        "ping must fail when writer pool is closed"
    );
    pool.close().await;
    assert!(
        pool.ping().await.is_err(),
        "ping must fail when full handle is closed"
    );
    Ok(())
}

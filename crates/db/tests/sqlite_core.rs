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
async fn namespaced_migrations_upgrade_legacy_table_and_allow_orthogonal_versions()
-> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePoolHandle::connect(SqlitePoolConfig::in_memory()).await?;

    // 1. Seed a legacy single-column `_schema_migrations` table with version=1.
    let legacy_sql = "CREATE TABLE _schema_migrations (\
            version INTEGER PRIMARY KEY, \
            description TEXT NOT NULL, \
            checksum_sha256 TEXT NOT NULL, \
            applied_at_ms INTEGER NOT NULL\
        );\
        CREATE TABLE legacy_items (id INTEGER PRIMARY KEY);";
    pool.writer_pool().execute(legacy_sql).await?;

    let m_app_1 = NamespacedMigration::new(
        1,
        "legacy_init",
        "CREATE TABLE IF NOT EXISTS legacy_items (id INTEGER PRIMARY KEY);",
    );
    sqlx::query(
        "INSERT INTO _schema_migrations (version, description, checksum_sha256, applied_at_ms) \
         VALUES (1, ?1, ?2, 1700000000000)",
    )
    .bind(m_app_1.description())
    .bind(m_app_1.checksum_sha256())
    .execute(pool.writer_pool())
    .await?;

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
async fn sqlite_idempotent_write_tx_canonicalizes_hashmap_and_accepts_legacy_digest()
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

    // Pre-0.9.0 legacy receipt stored with declaration-order `serde_json::to_vec` digest replays
    // cleanly during the dual-accept rollout window.
    #[derive(Serialize)]
    struct LegacyNonAlphaCmd {
        sku: String,
        amount_cents: i64,
    }
    let legacy_cmd = LegacyNonAlphaCmd {
        sku: "SKU-LEGACY".into(),
        amount_cents: 900,
    };
    let legacy_digest = svrkit_core::RequestDigest::from_legacy_json(&legacy_cmd)?;
    let canonical_digest = svrkit_core::RequestDigest::from_canonical_json(&legacy_cmd)?;
    assert_ne!(legacy_digest, canonical_digest);

    let key_legacy = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-legacy-1")?;
    let mut tx = pool.begin().await?;
    sqlx::query(
        "INSERT INTO idempotency_receipts \
            (principal_scope, operation, idempotency_key, request_sha256, status_code, response_body, created_at_ms, expires_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind("principal:user-canonical")
    .bind("orders.create")
    .bind(key_legacy.as_str())
    .bind(legacy_digest.as_str())
    .bind(201_i64)
    .bind(r#"{"order_seq":42}"#)
    .bind(clock.now_ms().as_millis())
    .bind(clock.now_ms().as_millis() + 60_000)
    .execute(tx.conn())
    .await?;
    tx.commit().await?;

    let req_legacy = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &legacy_cmd,
    )
    .with_idempotency_key(Some(&key_legacy));
    let exec_legacy = idempotent_write_tx(&pool, &req_legacy, async |_tx| {
        Ok::<_, SqliteError>(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 100 },
        ))
    })
    .await?;
    assert_eq!(
        exec_legacy,
        IdempotentExecution::Replayed(IdempotencyReceipt::with_code(
            201,
            OrderReceipt { order_seq: 42 }
        ))
    );

    // Different payload against the legacy stored receipt must still mismatch.
    let different_cmd = LegacyNonAlphaCmd {
        sku: "SKU-LEGACY".into(),
        amount_cents: 901,
    };
    let req_diff = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &different_cmd,
    )
    .with_idempotency_key(Some(&key_legacy));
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

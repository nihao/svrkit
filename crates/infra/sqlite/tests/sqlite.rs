//! Real SQLite engine integration tests for `svrkit-sqlite` (run automatically with zero
//! external dependencies):
//! - Concurrent reader + writer stress on isolated `:memory:` shared-cache and `tempfile` WAL
//! - `acquire_timeout` enforcement and read-only (`PRAGMA query_only = ON`) enforcement
//! - URI query-parameter preservation (`file:...?mode=rwc&cache=shared`, `mode=rw`)
//! - Schema migrations & SHA-256 tamper detection
//! - Principal-scoped `idempotent_write_tx` replay, mismatch, isolation, and TTL purge
//! - `SqliteOutboxStore` + `OutboxWorker` end-to-end delivery, concurrent `renew_lease`
//!   heartbeat, and `LeaseLost` protection

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::Executor as _;
use svrkit_core::{
    Clock as _, EpochMs, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution, PrincipalId,
    RetryClass,
};
use svrkit_runtime::EpochClock;
use svrkit_runtime::outbox::{
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailureAction,
    OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxStore as _, OutboxTopic,
    OutboxWorker, OutboxWorkerConfig,
};
use svrkit_sqlite::{
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, SqliteError, SqliteMigration,
    SqliteOutboxStore, SqliteOutboxTxExt as _, SqlitePoolConfig, SqlitePoolHandle,
    SqliteSynchronous, SqliteTxEnv as _, apply_migrations, idempotency_migration,
    idempotent_write_tx, outbox_migration, purge_expired_idempotency_receipts,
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
    let pool = SqlitePoolHandle::connect(
        SqlitePoolConfig::in_memory()
            .with_max_read_connections(4)
            .with_acquire_timeout(Duration::from_secs(3))
            .with_busy_timeout(Duration::from_secs(3)),
    )
    .await?;

    assert!(pool.is_in_memory());
    assert!(pool.effective_uri().contains("mode=memory"));
    assert!(pool.effective_uri().contains("cache=shared"));
    pool.check_ready().await?;

    let mig = SqliteMigration::new(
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
    let pool = SqlitePoolHandle::connect(
        SqlitePoolConfig::file(&db_path)
            .with_max_read_connections(4)
            .with_acquire_timeout(Duration::from_millis(250))
            .with_busy_timeout(Duration::from_secs(3))
            .with_synchronous(SqliteSynchronous::Normal),
    )
    .await?;

    assert!(!pool.is_in_memory());
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode;")
        .fetch_one(pool.writer_pool())
        .await?;
    assert!(mode.eq_ignore_ascii_case("wal"));

    apply_migrations(
        &pool,
        &[SqliteMigration::new(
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
    let pool =
        SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone())).await?;

    let report = apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            SqliteMigration::new(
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
            SqliteMigration::new(2, "create_orders", "CREATE TABLE orders (id INTEGER);"),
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

    let req1 = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&p1),
        "orders.create",
        &cmd_a,
    )
    .with_idempotency_key(Some(&key))
    .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(60)));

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
    .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(60)));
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
async fn sqlite_outbox_worker_delivery_heartbeat_renewal_and_lease_lost()
-> Result<(), Box<dyn std::error::Error>> {
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let pool =
        SqlitePoolHandle::connect(SqlitePoolConfig::in_memory().with_clock(clock.clone())).await?;

    apply_migrations(&pool, &[outbox_migration(1)]).await?;

    let topic = OutboxTopic::parse("notify.email")?;
    let (ack_id, slow_id, dlq_id) = {
        let mut tx = pool.begin().await?;
        let spec_ack = OutboxJobSpec::new(topic.clone(), serde_json::json!({ "kind": "ack" }), t0)
            .with_dedup_key("email:1")?;
        let (ack_id, out1) = tx.outbox().enqueue(&spec_ack).await?;
        assert_eq!(out1, OutboxEnqueueOutcome::Enqueued);

        // Deduplication returns same job ID.
        let (dup_id, out_dup) = tx.outbox().enqueue(&spec_ack).await?;
        assert_eq!(dup_id, ack_id);
        assert!(matches!(out_dup, OutboxEnqueueOutcome::Deduplicated { .. }));

        let spec_slow =
            OutboxJobSpec::new(topic.clone(), serde_json::json!({ "kind": "slow" }), t0);
        let (slow_id, _) = tx.outbox().enqueue(&spec_slow).await?;

        let spec_dlq = OutboxJobSpec::new(topic.clone(), serde_json::json!({ "kind": "dlq" }), t0);
        let (dlq_id, _) = tx.outbox().enqueue(&spec_dlq).await?;

        tx.commit().await?;
        (ack_id, slow_id, dlq_id)
    };

    // Wrap SqliteOutboxStore in a counting proxy to prove OutboxWorker's concurrent renew_lease
    // heartbeat actually executed against SQLite during slow job execution!
    let store = SqliteOutboxStore::new(pool.clone());
    let renewals = Arc::new(AtomicUsize::new(0));
    let lease_dur = Duration::from_millis(45);

    struct CountingStore {
        inner: SqliteOutboxStore,
        renewals: Arc<AtomicUsize>,
        clock: EpochClock,
    }

    impl svrkit_runtime::outbox::OutboxStore for CountingStore {
        type Error = svrkit_sqlite::SqliteOutboxError;

        async fn claim_batch(
            &self,
            owner: &str,
            limit: usize,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<Vec<OutboxJob>, Self::Error> {
            self.inner
                .claim_batch(owner, limit, lease_duration, now)
                .await
        }

        async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
            self.inner.ack(job_id, owner, now).await
        }

        async fn fail(
            &self,
            job_id: &str,
            owner: &str,
            reason: &str,
            retry_class: RetryClass,
            policy: OutboxRetryPolicy,
            now: EpochMs,
        ) -> Result<OutboxFailureAction, Self::Error> {
            self.inner
                .fail(job_id, owner, reason, retry_class, policy, now)
                .await
        }

        async fn renew_lease(
            &self,
            job_id: &str,
            owner: &str,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<bool, Self::Error> {
            // Advance injected clock slightly so lease_expires_at visibly advances in SQLite.
            let _ = self.clock.advance(Duration::from_millis(10));
            let ok = self
                .inner
                .renew_lease(job_id, owner, lease_duration, now)
                .await?;
            if ok {
                self.renewals.fetch_add(1, Ordering::AcqRel);
            }
            Ok(ok)
        }
    }

    let counting = CountingStore {
        inner: store.clone(),
        renewals: Arc::clone(&renewals),
        clock: clock.clone(),
    };
    let policy = OutboxRetryPolicy::default().with_lease_duration(lease_dur);
    let worker_cfg = OutboxWorkerConfig::new("sqlite-worker-1")?
        .with_batch_size(10)
        .with_job_timeout(Duration::from_secs(2))
        .with_retry_policy(policy);

    let worker = OutboxWorker::new(
        counting,
        |job: OutboxJob| async move {
            match job.payload.get("kind").and_then(serde_json::Value::as_str) {
                Some("ack") => OutboxDispatchOutcome::Ack,
                Some("slow") => {
                    // Long enough for renew_every (= 15ms) heartbeat to fire >= 2 times.
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    OutboxDispatchOutcome::Ack
                }
                _ => OutboxDispatchOutcome::DeadLetter {
                    reason: "permanent schema error".to_owned(),
                },
            }
        },
        clock.clone(),
        worker_cfg,
    );

    let summary = worker.run_once().await?;
    assert_eq!(
        summary,
        OutboxBatchSummary {
            claimed: 3,
            acked: 2,
            retried: 0,
            dead_lettered: 1,
            lease_lost: 0,
        }
    );
    assert!(
        renewals.load(Ordering::Acquire) >= 1,
        "expected concurrent renew_lease heartbeat to fire at least once"
    );

    let loaded_ack = store.load_job(&ack_id).await?.ok_or("missing ack job")?;
    assert_eq!(loaded_ack.status, OutboxStatus::Completed);
    let loaded_slow = store.load_job(&slow_id).await?.ok_or("missing slow job")?;
    assert_eq!(loaded_slow.status, OutboxStatus::Completed);
    let loaded_dlq = store.load_job(&dlq_id).await?.ok_or("missing dlq job")?;
    assert_eq!(loaded_dlq.status, OutboxStatus::DeadLettered);

    // LeaseLost contract: enqueue a job, worker-1 claims it, lease expires, worker-2 reclaims it,
    // then zombie worker-1's renew_lease / ack / fail all fail safely without overwriting worker-2!
    let now_claim = clock.now_ms();
    let zombie_job_id = {
        let mut tx = pool.begin().await?;
        let spec = OutboxJobSpec::new(
            topic,
            serde_json::json!({ "kind": "lease-race" }),
            now_claim,
        );
        let (id, _) = tx.outbox().enqueue(&spec).await?;
        tx.commit().await?;
        id
    };

    let c1 = store
        .claim_batch("worker-1", 5, Duration::from_secs(10), now_claim)
        .await?;
    assert_eq!(c1.len(), 1);
    assert_eq!(
        c1.first().map(|j| j.id.as_str()),
        Some(zombie_job_id.as_str())
    );

    let after_expiry = EpochMs::from_millis(now_claim.as_millis() + 20_000);
    let c2 = store
        .claim_batch("worker-2", 5, Duration::from_secs(10), after_expiry)
        .await?;
    assert_eq!(c2.len(), 1);
    assert_eq!(
        c2.first().and_then(|j| j.lease_owner.as_deref()),
        Some("worker-2")
    );

    // Zombie worker-1 cannot renew, ack, or fail the job.
    assert!(
        !store
            .renew_lease(
                &zombie_job_id,
                "worker-1",
                Duration::from_secs(10),
                after_expiry
            )
            .await?
    );
    assert!(!store.ack(&zombie_job_id, "worker-1", after_expiry).await?);
    let zombie_fail = store
        .fail(
            &zombie_job_id,
            "worker-1",
            "stale timeout",
            RetryClass::Transient,
            OutboxRetryPolicy::default(),
            after_expiry,
        )
        .await?;
    assert_eq!(zombie_fail, OutboxFailureAction::LeaseLost);

    // Worker-2 still owns and cleanly acks the job.
    assert!(store.ack(&zombie_job_id, "worker-2", after_expiry).await?);
    let final_job = store
        .load_job(&zombie_job_id)
        .await?
        .ok_or("missing reclaimed job")?;
    assert_eq!(final_job.status, OutboxStatus::Completed);

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn cancellation_safety_and_reader_acquire_timeout_work()
-> Result<(), Box<dyn std::error::Error>> {
    let pool = SqlitePoolHandle::connect(
        SqlitePoolConfig::in_memory()
            .with_max_read_connections(1)
            .with_acquire_timeout(Duration::from_millis(150))
            .with_busy_timeout(Duration::from_secs(2)),
    )
    .await?;

    apply_migrations(
        &pool,
        &[SqliteMigration::new(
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

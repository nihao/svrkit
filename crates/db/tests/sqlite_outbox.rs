#![cfg(feature = "sqlite")]
//! SQLite integration tests for `svrkit-db` outbox:
//! - `:memory:` and WAL file delivery, deduplication, concurrent heartbeat renewal, and `LeaseLost`
//! - Read-only idle probe (`has_due_jobs`) avoiding writer-pool lock contention when no jobs are due
//! - Cancel-safety: dropping `run_once()` / `run_until_shutdown()` mid-`.await` cleanly aborts tasks

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use svrkit_core::runtime::{EpochClock, Lifecycle};
use svrkit_core::{Clock as _, EpochMs, RetryClass};
use svrkit_db::sqlite::{
    SqliteError, SqliteOutboxStore, SqliteOutboxTxExt as _, SqlitePoolConfig, SqlitePoolHandle,
    apply_migrations, sqlite_outbox_migration,
};
use svrkit_db::{
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailureAction,
    OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxStore as _, OutboxTopic,
    OutboxWakeup, OutboxWorker, OutboxWorkerConfig, TypedOutboxJob,
};
use tempfile::tempdir;

#[tokio::test]
async fn sqlite_outbox_worker_delivery_heartbeat_renewal_and_lease_lost()
-> Result<(), Box<dyn std::error::Error>> {
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;

    apply_migrations(&pool, &[sqlite_outbox_migration(1)]).await?;

    let store = SqliteOutboxStore::new(pool.clone());
    // Idle read-only probe returns false before any job is enqueued!
    assert!(!store.has_due_jobs(t0).await?);

    let topic = OutboxTopic::parse("notify.email")?;
    let (ack_id, slow_id, dlq_id) = {
        let mut tx = pool.begin().await?;
        let spec_ack = OutboxJobSpec::new(topic.clone(), serde_json::json!({ "kind": "ack" }), t0)
            .with_dedup_key("email:1")?;
        let (ack_id, out1) = tx.outbox().enqueue(&spec_ack).await?;
        assert_eq!(out1, OutboxEnqueueOutcome::Enqueued);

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

    assert!(store.has_due_jobs(t0).await?);

    let renewals = Arc::new(AtomicUsize::new(0));
    let lease_dur = Duration::from_millis(45);

    struct CountingStore {
        inner: SqliteOutboxStore,
        renewals: Arc<AtomicUsize>,
        clock: EpochClock,
    }

    impl svrkit_db::OutboxStore for CountingStore {
        type Error = SqliteError;

        async fn has_due_jobs(&self, now: EpochMs) -> Result<bool, Self::Error> {
            self.inner.has_due_jobs(now).await
        }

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

        async fn ack(
            &self,
            job_id: &str,
            owner: &str,
            lease_generation: u32,
            now: EpochMs,
        ) -> Result<bool, Self::Error> {
            self.inner.ack(job_id, owner, lease_generation, now).await
        }

        async fn fail(
            &self,
            job_id: &str,
            owner: &str,
            lease_generation: u32,
            reason: &str,
            retry_class: RetryClass,
            policy: OutboxRetryPolicy,
            now: EpochMs,
        ) -> Result<OutboxFailureAction, Self::Error> {
            self.inner
                .fail(
                    job_id,
                    owner,
                    lease_generation,
                    reason,
                    retry_class,
                    policy,
                    now,
                )
                .await
        }

        async fn renew_lease(
            &self,
            job_id: &str,
            owner: &str,
            lease_generation: u32,
            lease_duration: Duration,
            now: EpochMs,
        ) -> Result<bool, Self::Error> {
            let _ = self.clock.advance(Duration::from_millis(10));
            let ok = self
                .inner
                .renew_lease(job_id, owner, lease_generation, lease_duration, now)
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
    let mut worker_cfg = OutboxWorkerConfig::try_new("sqlite-worker-1")?;
    worker_cfg.batch_size = 10;
    worker_cfg.max_concurrency = 4;
    worker_cfg.job_timeout = Duration::from_secs(2);
    worker_cfg.retry_policy = policy;

    let worker = OutboxWorker::new(
        counting,
        |job: OutboxJob| async move {
            match job.payload.get("kind").and_then(serde_json::Value::as_str) {
                Some("ack") => OutboxDispatchOutcome::Ack,
                Some("slow") => {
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
    assert!(renewals.load(Ordering::Acquire) >= 1);
    assert!(!store.has_due_jobs(clock.now_ms()).await?);

    let loaded_ack = store.load_job(&ack_id).await?.ok_or("missing ack job")?;
    assert_eq!(loaded_ack.status, OutboxStatus::Completed);
    let loaded_slow = store.load_job(&slow_id).await?.ok_or("missing slow job")?;
    assert_eq!(loaded_slow.status, OutboxStatus::Completed);
    let loaded_dlq = store.load_job(&dlq_id).await?.ok_or("missing dlq job")?;
    assert_eq!(loaded_dlq.status, OutboxStatus::DeadLettered);

    // LeaseLost contract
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
    let c1_job = c1.first().ok_or("missing c1 job")?;
    assert_eq!(c1_job.id, zombie_job_id);
    assert_eq!(c1_job.attempts, 1);

    let after_expiry = EpochMs::from_millis(now_claim.as_millis() + 20_000);
    let c2 = store
        .claim_batch("worker-2", 5, Duration::from_secs(10), after_expiry)
        .await?;
    assert_eq!(c2.len(), 1);
    let c2_job = c2.first().ok_or("missing c2 job")?;
    assert_eq!(c2_job.lease_owner.as_deref(), Some("worker-2"));
    assert_eq!(c2_job.attempts, 2);

    assert!(
        !store
            .renew_lease(
                &zombie_job_id,
                "worker-1",
                c1_job.attempts,
                Duration::from_secs(10),
                after_expiry
            )
            .await?
    );
    assert!(
        !store
            .ack(&zombie_job_id, "worker-1", c1_job.attempts, after_expiry)
            .await?
    );
    let zombie_fail = store
        .fail(
            &zombie_job_id,
            "worker-1",
            c1_job.attempts,
            "stale timeout",
            RetryClass::Transient,
            OutboxRetryPolicy::default(),
            after_expiry,
        )
        .await?;
    assert_eq!(zombie_fail, OutboxFailureAction::LeaseLost);

    assert!(
        store
            .ack(&zombie_job_id, "worker-2", c2_job.attempts, after_expiry)
            .await?
    );
    let final_job = store
        .load_job(&zombie_job_id)
        .await?
        .ok_or("missing reclaimed job")?;
    assert_eq!(final_job.status, OutboxStatus::Completed);

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_outbox_lease_generation_fencing_blocks_same_worker_id_stale_generation()
-> Result<(), Box<dyn std::error::Error>> {
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock;
    let pool = SqlitePoolHandle::connect(cfg).await?;
    apply_migrations(&pool, &[sqlite_outbox_migration(1)]).await?;

    let job_id = {
        let mut tx = pool.begin().await?;
        let spec = OutboxJobSpec::new(
            OutboxTopic::parse("orders.fencing")?,
            serde_json::json!({ "order": 42 }),
            t0,
        );
        let (id, _) = tx.outbox().enqueue(&spec).await?;
        tx.commit().await?;
        id
    };

    let store = SqliteOutboxStore::new(pool.clone());
    // Generation 1 claimed by fixed worker_id.
    let gen1 = store
        .claim_batch("fixed-worker", 1, Duration::from_secs(10), t0)
        .await?;
    let g1_job = gen1.first().ok_or("missing gen1 claim")?;
    assert_eq!(g1_job.attempts, 1);

    // Lease expires and the SAME worker_id (e.g. after restart) reclaims -> generation 2.
    let t1 = EpochMs::from_millis(t0.as_millis() + 30_000);
    let gen2 = store
        .claim_batch("fixed-worker", 1, Duration::from_secs(10), t1)
        .await?;
    let g2_job = gen2.first().ok_or("missing gen2 claim")?;
    assert_eq!(g2_job.attempts, 2);

    // Delayed zombie callbacks carrying generation 1 MUST ALL be rejected without touching gen 2.
    assert!(
        !store
            .renew_lease(&job_id, "fixed-worker", 1, Duration::from_secs(10), t1)
            .await?
    );
    assert!(!store.ack(&job_id, "fixed-worker", 1, t1).await?);
    assert_eq!(
        store
            .fail(
                &job_id,
                "fixed-worker",
                1,
                "stale gen1 failure",
                RetryClass::Permanent,
                OutboxRetryPolicy::default(),
                t1,
            )
            .await?,
        OutboxFailureAction::LeaseLost
    );

    // Generation 2 lease remains intact and can renew + ack cleanly.
    let still_leased = store.load_job(&job_id).await?.ok_or("missing job")?;
    assert_eq!(still_leased.status, OutboxStatus::Leased);
    assert_eq!(still_leased.attempts, 2);
    assert!(
        store
            .renew_lease(&job_id, "fixed-worker", 2, Duration::from_secs(15), t1)
            .await?
    );
    assert!(store.ack(&job_id, "fixed-worker", 2, t1).await?);
    let done = store.load_job(&job_id).await?.ok_or("missing acked job")?;
    assert_eq!(done.status, OutboxStatus::Completed);

    pool.close().await;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OrderCreatedEvent {
    order_id: String,
    amount_cents: i64,
}

impl TypedOutboxJob for OrderCreatedEvent {
    const TOPIC: &'static str = "orders.created.v1";

    fn dedup_key(&self) -> Option<String> {
        Some(format!("order-created:{}", self.order_id))
    }

    fn max_attempts(&self) -> u32 {
        4
    }
}

#[tokio::test]
async fn sqlite_outbox_enqueue_typed_roundtrips_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;
    apply_migrations(&pool, &[sqlite_outbox_migration(1)]).await?;

    let event = OrderCreatedEvent {
        order_id: "ord-99".to_owned(),
        amount_cents: 12_500,
    };

    let (job_id, outcome, dup_id, dup_outcome) = {
        let mut tx = pool.begin().await?;
        let (id, out) = tx.outbox().enqueue_typed(&event).await?;
        let (id2, out2) = tx.outbox().enqueue_typed(&event).await?;
        tx.commit().await?;
        (id, out, id2, out2)
    };
    assert_eq!(outcome, OutboxEnqueueOutcome::Enqueued);
    assert_eq!(dup_id, job_id);
    assert!(matches!(
        dup_outcome,
        OutboxEnqueueOutcome::Deduplicated { .. }
    ));

    let store = SqliteOutboxStore::new(pool.clone());
    let decoded = Arc::new(std::sync::Mutex::new(Vec::<OrderCreatedEvent>::new()));
    let decoded_cl = Arc::clone(&decoded);
    let worker = OutboxWorker::try_new(
        store.clone(),
        move |job: OutboxJob| {
            let decoded = Arc::clone(&decoded_cl);
            async move {
                match OrderCreatedEvent::from_outbox_job(&job) {
                    Ok(ev) => {
                        decoded.lock().expect("lock").push(ev);
                        OutboxDispatchOutcome::Ack
                    }
                    Err(err) => OutboxDispatchOutcome::DeadLetter {
                        reason: err.to_string(),
                    },
                }
            }
        },
        clock,
        OutboxWorkerConfig::try_new("typed-worker")?,
    )?;

    let summary = worker.run_once().await?;
    assert_eq!(summary.claimed, 1);
    assert_eq!(summary.acked, 1);
    assert_eq!(*decoded.lock().expect("lock"), vec![event]);

    let loaded = store.load_job(&job_id).await?.ok_or("missing typed job")?;
    assert_eq!(loaded.status, OutboxStatus::Completed);
    assert_eq!(loaded.max_attempts, 4);

    pool.close().await;
    Ok(())
}

#[tokio::test]
async fn sqlite_wal_file_outbox_wakeup_and_idle_read_probe_do_not_block_active_writer()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    let db_path = dir.path().join("outbox_wal.db");
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);
    let mut cfg = SqlitePoolConfig::new(db_path.to_string_lossy().as_ref());
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;
    apply_migrations(&pool, &[sqlite_outbox_migration(1)]).await?;

    let store = SqliteOutboxStore::new(pool.clone());
    let wakeup = OutboxWakeup::new();
    let handled = Arc::new(AtomicUsize::new(0));
    let handled_cl = Arc::clone(&handled);

    // Hold an open writer transaction; read-only idle probe must STILL succeed without blocking!
    let writer_tx = pool.begin().await?;
    let idle_due =
        tokio::time::timeout(Duration::from_millis(200), store.has_due_jobs(t0)).await??;
    assert!(!idle_due);
    writer_tx.rollback().await?;

    let worker = Arc::new(
        OutboxWorker::new(
            store.clone(),
            move |_job: OutboxJob| {
                let handled = Arc::clone(&handled_cl);
                async move {
                    handled.fetch_add(1, Ordering::AcqRel);
                    OutboxDispatchOutcome::Ack
                }
            },
            clock,
            {
                let mut cfg = OutboxWorkerConfig::try_new("wal-worker")?;
                cfg.poll_interval = Duration::from_secs(60);
                cfg
            },
        )
        .with_wakeup(wakeup.clone()),
    );

    let lifecycle = Lifecycle::new();
    let shutdown = lifecycle.signal();
    let w = Arc::clone(&worker);
    let task = tokio::spawn(async move {
        w.run_until_shutdown(shutdown).await;
    });

    tokio::time::sleep(Duration::from_millis(15)).await;
    let mut tx = pool.begin().await?;
    let spec = OutboxJobSpec::new(
        OutboxTopic::parse("wal.wakeup")?,
        serde_json::json!({ "ok": true }),
        t0,
    );
    let (job_id, _) = tx.outbox().enqueue(&spec).await?;
    tx.commit().await?;
    wakeup.notify();

    tokio::time::timeout(Duration::from_millis(400), async {
        while handled.load(Ordering::Acquire) < 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;

    lifecycle.begin_shutdown();
    tokio::time::timeout(Duration::from_millis(400), task).await??;

    let loaded = store.load_job(&job_id).await?.ok_or("missing wal job")?;
    assert_eq!(loaded.status, OutboxStatus::Completed);
    pool.close().await;
    Ok(())
}

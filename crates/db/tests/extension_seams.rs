//! Contract tests locking the public external-mechanism extension seams on `svrkit-db`:
//! - Blanket external `TxExt` trait composing over `SqliteTxEnv` (and `PgTxEnv` compile-time check)
//! - Orthogonal `NamespacedMigration` tracks owned by an external mechanism
//! - Single-TX ACID composition with `idempotent_write_tx`, `SqliteOutboxTxExt`, and
//!   `ApplicationError` `?` propagation (zero hand-written aggregate Error enums)
//! - Per-`.await` Future-drop cancellation safety on `idempotent_write_tx` and `OutboxWorker`

#![cfg(feature = "sqlite")]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    ApplicationError, EpochMs, IdempotencyKey, IdempotencyPolicy, IdempotencyPrincipal,
    IdempotencyReceipt, IdempotentExecution, NamespacedMigration, PrincipalId,
};
use svrkit_db::sqlite::{
    IdempotentTxRequest, SqliteError, SqliteOutboxStore, SqliteOutboxTxExt as _, SqlitePoolConfig,
    SqlitePoolHandle, SqliteTxEnv, apply_migrations, idempotency_migration, idempotent_write_tx,
    sqlite_outbox_migration,
};
use svrkit_db::{
    OutboxDispatchOutcome, OutboxJob, OutboxJobSpec, OutboxStatus, OutboxTopic, OutboxWorker,
    OutboxWorkerConfig,
};

// --- Simulated external mechanism crate composing solely through public extension seams ---

fn external_ledger_migration(version: i64) -> NamespacedMigration {
    NamespacedMigration::namespaced(
        "external_ledger",
        version,
        "external_ledger_entries",
        "CREATE TABLE IF NOT EXISTS external_ledger_entries (\
             entry_id TEXT PRIMARY KEY, \
             actor_id TEXT NOT NULL, \
             correlation_id TEXT, \
             amount INTEGER NOT NULL\
         );",
    )
}

trait ExternalLedgerTxExt: SqliteTxEnv {
    async fn record_entry(&mut self, amount: i64) -> Result<String, SqliteError> {
        let now = self.clock().now_ms();
        let entry_id = self.id_generator().next_uuid_v7(now).to_string();
        let actor_id = self
            .principal()
            .map_or("system", PrincipalId::as_str)
            .to_owned();
        let correlation_id = self.correlation_id().map(str::to_owned);
        sqlx::query(
            "INSERT INTO external_ledger_entries (entry_id, actor_id, correlation_id, amount) \
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&entry_id)
        .bind(&actor_id)
        .bind(&correlation_id)
        .bind(amount)
        .execute(self.conn())
        .await?;
        Ok(entry_id)
    }
}

impl<T: SqliteTxEnv + ?Sized> ExternalLedgerTxExt for T {}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct TransferCmd {
    amount: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TransferReceipt {
    entry_id: String,
    outbox_job_id: String,
}

#[tokio::test]
async fn external_mechanism_composes_atomically_via_tx_env_and_application_error()
-> Result<(), Box<dyn std::error::Error>> {
    let now = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(now);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;

    let migrations = [
        idempotency_migration(1),
        sqlite_outbox_migration(1),
        external_ledger_migration(1),
    ];
    let report = apply_migrations(&pool, &migrations).await?;
    assert_eq!(report.newly_applied, vec![1, 1, 1]);

    let principal = PrincipalId::parse("user-seam-1")?;
    let key = IdempotencyKey::parse("seam-key-1", IdempotencyPolicy::REQUIRED_160_SAFE)?;
    let cmd = TransferCmd { amount: 500 };
    let req = IdempotentTxRequest::new(
        IdempotencyPrincipal::Authenticated(&principal),
        "ledger.transfer",
        &cmd,
    )
    .with_idempotency_key(Some(&key))
    .with_correlation_id(Some("corr-seam-1"));

    // Zero custom aggregate error enum: closure returns ApplicationError directly via `?`!
    let exec: IdempotentExecution<IdempotencyReceipt<TransferReceipt>> =
        idempotent_write_tx(&pool, &req, async |tx| -> Result<_, ApplicationError> {
            let entry_id = tx.record_entry(cmd.amount).await?;
            let topic = OutboxTopic::parse("ledger.recorded")
                .map_err(|e| ApplicationError::bad_request("BAD_TOPIC", e.to_string()))?;
            let spec = OutboxJobSpec::new(topic, json!({ "entry_id": &entry_id }), now);
            let (outbox_job_id, _) = tx.outbox().enqueue(&spec).await?;
            Ok(IdempotencyReceipt::with_code(
                201,
                TransferReceipt {
                    entry_id,
                    outbox_job_id,
                },
            ))
        })
        .await?;

    let IdempotentExecution::Executed(receipt) = exec else {
        return Err("expected Executed on first attempt".into());
    };
    assert_eq!(receipt.code, 201);

    // Replay returns identical receipt without duplicating ledger row or outbox job.
    let replay: IdempotentExecution<IdempotencyReceipt<TransferReceipt>> =
        idempotent_write_tx(&pool, &req, async |_tx| -> Result<_, ApplicationError> {
            Err(ApplicationError::internal("UNEXPECTED", "must not re-run"))
        })
        .await?;
    assert_eq!(replay, IdempotentExecution::Replayed(receipt.clone()));

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM external_ledger_entries")
        .fetch_one(pool.reader_pool())
        .await?;
    assert_eq!(count, 1);

    // OutboxWorker processes the atomically enqueued job.
    let store = SqliteOutboxStore::new(pool.clone());
    let worker = OutboxWorker::new(
        store.clone(),
        |_job: OutboxJob| async move { OutboxDispatchOutcome::Ack },
        clock,
        OutboxWorkerConfig::try_new("seam-worker")?,
    );
    let summary = worker.run_once().await?;
    assert_eq!(summary.acked, 1);
    let loaded = store
        .load_job(&receipt.payload.outbox_job_id)
        .await?
        .ok_or("missing job")?;
    assert_eq!(loaded.status, OutboxStatus::Completed);

    pool.ping().await?;
    pool.close().await;
    Ok(())
}

fn noop_waker() -> &'static Waker {
    Waker::noop()
}

#[tokio::test]
async fn idempotent_write_tx_and_outbox_worker_are_cancel_safe_across_poll_drop_points()
-> Result<(), Box<dyn std::error::Error>> {
    let now = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(now);
    let mut cfg = SqlitePoolConfig::in_memory();
    cfg.clock = clock.clone();
    let pool = SqlitePoolHandle::connect(cfg).await?;
    apply_migrations(
        &pool,
        &[
            idempotency_migration(1),
            sqlite_outbox_migration(1),
            external_ledger_migration(1),
        ],
    )
    .await?;

    let principal = PrincipalId::parse("user-cancel-1")?;

    // Drop idempotent_write_tx future after 1..=5 manual polls; subsequent clean run must succeed
    // without leaking locks or partial rows.
    for drop_after_polls in 1..=5 {
        let key = IdempotencyKey::parse(
            &format!("cancel-key-{drop_after_polls}"),
            IdempotencyPolicy::REQUIRED_160_SAFE,
        )?;
        let cmd = TransferCmd {
            amount: i64::from(drop_after_polls),
        };
        let req = IdempotentTxRequest::new(
            IdempotencyPrincipal::Authenticated(&principal),
            "ledger.cancel_test",
            &cmd,
        )
        .with_idempotency_key(Some(&key));

        {
            let fut = idempotent_write_tx(&pool, &req, async |tx| -> Result<_, ApplicationError> {
                let entry_id = tx.record_entry(cmd.amount).await?;
                Ok(IdempotencyReceipt::with_code(201, entry_id))
            });
            let mut pinned = Box::pin(fut);
            let mut cx = Context::from_waker(noop_waker());
            for _ in 0..drop_after_polls {
                if Pin::as_mut(&mut pinned).poll(&mut cx).is_ready() {
                    break;
                }
            }
            // Drop future immediately — must release SQLite writer cleanly via RAII Drop.
        }

        // Subsequent non-cancelled call with same key must succeed cleanly (either Executed or Replayed).
        let final_res: IdempotentExecution<IdempotencyReceipt<String>> =
            idempotent_write_tx(&pool, &req, async |tx| -> Result<_, ApplicationError> {
                let entry_id = tx.record_entry(cmd.amount).await?;
                Ok(IdempotencyReceipt::with_code(201, entry_id))
            })
            .await?;
        assert!(matches!(
            final_res,
            IdempotentExecution::Executed(_) | IdempotentExecution::Replayed(_)
        ));
    }

    // Also verify OutboxWorker::run_once is cancel-safe when dropped mid-poll.
    let store = SqliteOutboxStore::new(pool.clone());
    let worker = OutboxWorker::new(
        store,
        |_job: OutboxJob| async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            OutboxDispatchOutcome::Ack
        },
        clock,
        OutboxWorkerConfig::try_new("cancel-worker")?,
    );
    {
        let fut = worker.run_once();
        let mut pinned = Box::pin(fut);
        let mut cx = Context::from_waker(noop_waker());
        let _ = Pin::as_mut(&mut pinned).poll(&mut cx);
    }
    // Pool must remain healthy and responsive after mid-flight future drops.
    pool.ping().await?;
    pool.close().await;
    Ok(())
}

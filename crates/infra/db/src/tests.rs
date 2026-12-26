//! Integration and adversarial tests for `svrkit-db` covering SQLite `:memory:` / WAL file mode,
//! read-only isolation, strong-type decoding + `CorruptFact` escalation, mid-`.await` drop
//! cancellation safety, idempotency, migrations, retry, and outbox.

#[cfg(feature = "sqlite")]
mod sqlite_tests {
    use std::future::Future as _;
    use std::pin::pin;
    use std::task::{Context, Waker};
    #[cfg(feature = "outbox")]
    use std::time::Duration;

    use serde::{Deserialize, Serialize};
    use svrkit_core::{
        ApplicationError, ClassifyRetry as _, EpochMs, ErrorExposure, IdempotencyKey,
        IdempotencyReceipt, IdempotencyScope, IdempotentExecution, RetryClass,
        compute_payload_sha256_bytes, define_id_type,
    };

    use crate::{
        Db, DbConfig, DbError, DbIdempotencyStore, DbRow, DbSequenceStore, DbText, FromDbRow,
        Migration, SqlitePoolConfig, query,
    };

    define_id_type!(pub DemoItemId, DemoItemTag);

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DemoItem {
        id: DemoItemId,
        title: String,
        created_at: EpochMs,
    }

    impl FromDbRow for DemoItem {
        fn from_db_row(row: &DbRow) -> Result<Self, DbError> {
            Ok(Self {
                id: row.try_get("id")?,
                title: row.try_get("title")?,
                created_at: row.try_get("created_at_ms")?,
            })
        }
    }

    const ITEMS_MIGRATION: Migration = Migration::new(
        1,
        "create_demo_items",
        "CREATE TABLE IF NOT EXISTS demo_items (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            created_at_ms BIGINT NOT NULL
        );",
    );

    #[tokio::test]
    async fn sqlite_in_memory_typed_query_decode_and_corrupt_fact_escalation() {
        let db = Db::open_in_memory().await.expect("open in memory");
        let report = db.migrate(&[ITEMS_MIGRATION]).await.expect("migrate");
        assert_eq!(report.newly_applied, 1);
        assert_eq!(report.current_version, Some(1));

        let id = DemoItemId::parse("item-1").expect("id");
        let ts = EpochMs::from_millis(1_700_000_000_000);
        let mut tx = db.begin().await.expect("begin");
        query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
            .bind(&id)
            .bind("first")
            .bind(ts)
            .execute(&mut tx)
            .await
            .expect("insert");
        tx.commit().await.expect("commit");

        let mut rtx = db.begin_read().await.expect("begin_read");
        let loaded: DemoItem =
            query("SELECT id, title, created_at_ms FROM demo_items WHERE id = $1")
                .bind(&id)
                .fetch_one_as(&mut rtx)
                .await
                .expect("load");
        assert_eq!(
            loaded,
            DemoItem {
                id: id.clone(),
                title: "first".to_owned(),
                created_at: ts,
            }
        );

        // Read transaction must reject writes via PRAGMA query_only = ON.
        let ro_err = query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
            .bind("item-ro")
            .bind("blocked")
            .bind(ts)
            .execute(&mut rtx)
            .await
            .expect_err("read tx must reject writes");
        assert_eq!(ro_err.retry_class(), RetryClass::Permanent);
        drop(rtx);

        // Insert a dirty ID (blank string) and verify strong-type decode escalates to CorruptFact.
        let mut tx2 = db.begin().await.expect("begin2");
        query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
            .bind("   ")
            .bind("dirty")
            .bind(ts)
            .execute(&mut tx2)
            .await
            .expect("insert dirty");
        tx2.commit().await.expect("commit dirty");

        let mut rtx2 = db.begin_read().await.expect("begin_read2");
        let err = query("SELECT id, title, created_at_ms FROM demo_items WHERE title = $1")
            .bind("dirty")
            .fetch_one_as::<DemoItem>(&mut rtx2)
            .await
            .expect_err("dirty id must fail closed");
        assert!(matches!(err, DbError::Corrupt(_)));
        assert_eq!(err.retry_class(), RetryClass::Permanent);
        let app_err = ApplicationError::from(err);
        assert!(app_err.is_corrupt_fact());
        assert_eq!(app_err.exposure(), ErrorExposure::CorruptFact);
        drop(rtx2);

        // Also test sqlx escape hatch with DbText<DemoItemId>.
        let pool = db.as_sqlite_writer().expect("sqlite pool");
        let dirty_sqlx = sqlx::query_scalar::<_, DbText<DemoItemId>>(
            "SELECT id FROM demo_items WHERE title = 'dirty'",
        )
        .fetch_one(pool)
        .await
        .expect_err("DbText decode must fail closed on dirty id");
        assert!(svrkit_core::contains_corrupt_fact(&dirty_sqlx));
    }

    #[tokio::test]
    async fn sqlite_in_memory_mid_await_drop_is_cancellation_safe() {
        let db = Db::open_in_memory().await.expect("open");
        db.migrate(&[ITEMS_MIGRATION]).await.expect("migrate");

        // Start a read_tx (which sets PRAGMA query_only = ON) and drop the future mid-await.
        {
            let mut fut = pin!(async {
                let mut rtx = db.begin_read().await.expect("read");
                let _c: i64 = query("SELECT COUNT(*) FROM demo_items")
                    .fetch_scalar(&mut rtx)
                    .await
                    .expect("count");
                tokio::task::yield_now().await;
            });
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = fut.as_mut().poll(&mut cx);
        }

        // Subsequent write transaction must succeed cleanly (after_release reset query_only = OFF).
        let mut tx = db.begin().await.expect("begin write after dropped read");
        query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
            .bind("after-cancel")
            .bind("ok")
            .bind(EpochMs::from_millis(1234))
            .execute(&mut tx)
            .await
            .expect("write after cancel");
        tx.commit().await.expect("commit");

        // Drop an uncommitted write_tx mid-flight and confirm atomic rollback.
        {
            let mut tx = db.begin().await.expect("begin uncommitted");
            query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
                .bind("rolled-back")
                .bind("ghost")
                .bind(EpochMs::from_millis(5678))
                .execute(&mut tx)
                .await
                .expect("insert");
            // Drop without commit!
        }

        let mut rtx = db.begin_read().await.expect("read verify");
        let count: i64 = query("SELECT COUNT(*) FROM demo_items")
            .fetch_scalar(&mut rtx)
            .await
            .expect("count");
        assert_eq!(count, 1);
    }

    #[tokio::test]
    async fn sqlite_wal_file_mode_separates_writer_and_readonly_readers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("app.db");
        let db = Db::open_sqlite_file(&db_path, SqlitePoolConfig::new().with_read_pool_size(2))
            .await
            .expect("open wal file");
        assert!(!db.is_in_memory());

        let idem = DbIdempotencyStore::new();
        db.migrate(&[
            idem.migration(1),
            Migration::new(2, "items", ITEMS_MIGRATION.sqlite_sql),
        ])
        .await
        .expect("migrate");

        let scope = IdempotencyScope::GLOBAL;
        let key = IdempotencyKey::parse_printable_128("req-wal-1").expect("key");
        let cmd = "create-wal-item";
        let digest = compute_payload_sha256_bytes(&cmd).expect("digest");

        let first = db
            .idempotent_tx(&scope, "item.create", Some(&key), &cmd, |tx| {
                Box::pin(async move {
                    query("INSERT INTO demo_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
                        .bind("wal-1")
                        .bind("hello-wal")
                        .bind(EpochMs::from_millis(42))
                        .execute(tx)
                        .await?;
                    Ok::<_, DbError>(IdempotencyReceipt::with_code(201, "wal-1".to_owned()))
                })
            })
            .await
            .expect("first");
        assert_eq!(
            first,
            IdempotentExecution::Executed(IdempotencyReceipt::with_code(201, "wal-1".to_owned()))
        );

        let replay = db
            .idempotent_tx(&scope, "item.create", Some(&key), &cmd, |_tx| {
                Box::pin(async move {
                    Ok::<_, DbError>(IdempotencyReceipt::with_code(201, "never".to_owned()))
                })
            })
            .await
            .expect("replay");
        assert_eq!(
            replay,
            IdempotentExecution::Replayed(IdempotencyReceipt::with_code(201, "wal-1".to_owned()))
        );

        // Mismatch digest returns non-error Mismatch.
        {
            let mut tx = db.begin().await.expect("begin mismatch");
            let mismatch = idem
                .evaluate_replay::<String>(&mut tx, &scope, "item.create", &key, &[0xFF; 32])
                .await
                .expect("eval mismatch");
            assert!(mismatch.is_mismatch());
        }
        let _ = digest;

        // Readiness probe passes without touching writer lock.
        db.check_ready().await.expect("ready");
        assert!(db.write_lock_wait_stats().acquisitions >= 1);

        // Re-open via DbConfig URL.
        let cfg = DbConfig::new(format!("sqlite://{}", db_path.display()));
        let db2 = Db::connect(&cfg).await.expect("connect via url");
        {
            let mut rtx = db2.begin_read().await.expect("read2");
            let title: String = query("SELECT title FROM demo_items WHERE id = $1")
                .bind("wal-1")
                .fetch_scalar(&mut rtx)
                .await
                .expect("title");
            assert_eq!(title, "hello-wal");
        }
        db2.close().await;
        db.close().await;
    }

    #[cfg(feature = "outbox")]
    #[tokio::test]
    async fn sqlite_outbox_lifecycle_and_cancellation_safety() {
        use svrkit_core::outbox::{
            OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxJobSpec, OutboxTopic,
        };
        use svrkit_runtime::{EpochClock, OutboxStore as _, OutboxWorker, OutboxWorkerConfig};

        use crate::{DbOutboxPoolStore, DbOutboxStore, outbox_jobs_migration};

        let db = Db::open_in_memory().await.expect("open");
        db.migrate(&[outbox_jobs_migration(1)])
            .await
            .expect("migrate");

        let now = EpochMs::from_millis(1_700_000_000_000);
        let spec = OutboxJobSpec::new(
            OutboxTopic::parse("order.created").expect("topic"),
            serde_json::json!({"orderId": "ord-1"}),
            now,
        )
        .with_dedup_key("ord-1")
        .expect("dedup");

        let mut tx = db.begin().await.expect("begin");
        let enq1 = DbOutboxStore::enqueue(&mut tx, "job-1", &spec, now)
            .await
            .expect("enq1");
        assert_eq!(enq1, OutboxEnqueueOutcome::Enqueued);
        let enq2 = DbOutboxStore::enqueue(&mut tx, "job-2", &spec, now)
            .await
            .expect("enq2");
        assert_eq!(
            enq2,
            OutboxEnqueueOutcome::Deduplicated {
                existing_job_id: "job-1".to_owned()
            }
        );
        tx.commit().await.expect("commit");

        // Cancellation test: drop claim_batch mid-flight.
        let pool_store = DbOutboxPoolStore::new(db.clone());
        {
            let mut fut = pin!(pool_store.claim_batch("w-cancel", 4, Duration::from_secs(30), now));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = fut.as_mut().poll(&mut cx);
        }

        // Worker runs cleanly and processes any remaining due job.
        let worker = OutboxWorker::new(
            pool_store,
            |_job| async { OutboxDispatchOutcome::Ack },
            EpochClock::fixed_millis(now.as_millis() + 60_000),
            OutboxWorkerConfig::new("w-1").expect("cfg"),
        );
        let summary = worker.run_once().await.expect("run_once");
        assert!(summary.claimed <= 1);
        assert_eq!(summary.acked, summary.claimed);
    }

    #[tokio::test]
    async fn sqlite_sequence_store_is_monotonic_transactional_and_fails_closed_on_corrupt_rows() {
        let db = Db::open_in_memory().await.expect("open in memory");
        let seq = DbSequenceStore::new();
        db.migrate(&[seq.migration(1)]).await.expect("migrate");

        let mut tx = db.begin().await.expect("begin");
        assert_eq!(seq.current(&mut tx, "order_no").await.expect("cur0"), None);
        assert_eq!(seq.next(&mut tx, "order_no").await.expect("next1"), 1);
        assert_eq!(seq.next(&mut tx, "order_no").await.expect("next2"), 2);
        assert_eq!(
            seq.current(&mut tx, "order_no").await.expect("cur2"),
            Some(2)
        );
        tx.commit().await.expect("commit");

        // Rolled-back transaction must not advance persisted sequence.
        let mut tx_abort = db.begin().await.expect("begin abort");
        assert_eq!(seq.next(&mut tx_abort, "order_no").await.expect("next3"), 3);
        tx_abort.rollback().await.expect("rollback");

        let mut tx_after = db.begin().await.expect("begin after");
        assert_eq!(
            seq.next(&mut tx_after, "order_no")
                .await
                .expect("next3 again"),
            3
        );
        // Blank or untrimmed name rejected.
        assert!(matches!(
            seq.next(&mut tx_after, "  ").await,
            Err(DbError::InvalidConfig(_))
        ));
        tx_after.commit().await.expect("commit after");

        // Corrupt negative value escalates to CorruptFact.
        let mut tx_corrupt = db.begin().await.expect("begin corrupt");
        query("INSERT INTO db_sequences (seq_name, last_value) VALUES ($1, $2)")
            .bind("bad_seq")
            .bind(-5_i64)
            .execute(&mut tx_corrupt)
            .await
            .expect("insert corrupt");
        let err = seq
            .current(&mut tx_corrupt, "bad_seq")
            .await
            .expect_err("corrupt seq must fail closed");
        assert!(matches!(err, DbError::Corrupt(_)));
    }
}

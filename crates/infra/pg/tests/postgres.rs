//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for `svrkit-pg`.
//!
//! Run with `SVRKIT_TEST_PG_URL=postgres://... cargo test -p svrkit-pg --test postgres -- --ignored`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::Executor as _;
use svrkit_core::{
    Clock as _, EpochMs, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution, PrincipalId,
    RetryClass,
};
use svrkit_pg::{
    AuditChainTamperError, AuditEntryDraft, IdempotencyPrincipal, IdempotentTxConfig,
    IdempotentTxRequest, PgAuditTxExt as _, PgOutboxStore, PgOutboxTxExt as _, PgPoolConfig,
    PgPoolHandle, PgSchema, PgTimestamptz, apply_migrations, audit_migration,
    idempotency_migration, idempotent_write_tx, outbox_migration,
    purge_expired_idempotency_receipts, verify_audit_chain,
};
use svrkit_runtime::EpochClock;
use svrkit_runtime::outbox::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus,
    OutboxStore as _, OutboxTopic,
};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct DemoCmd {
    amount: i64,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct DemoRes {
    ok: bool,
    attempt: u32,
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn catalog_only_migrations_timestamptz_and_idempotent_tx_work_on_real_postgres()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pg_t_{}", suffix.get(..12).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_123));

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        // Verify search_path is strictly pg_catalog.
        let sp: String = sqlx::query_scalar("SELECT pg_catalog.current_setting('search_path')")
            .fetch_one(pool.pool())
            .await?;
        assert_eq!(sp, "pg_catalog");

        // Verify PgTimestamptz round-trip natively over TIMESTAMPTZ.
        let ts = PgTimestamptz::from_epoch_ms(EpochMs::from_millis(1_760_000_000_123));
        let echoed: PgTimestamptz = sqlx::query_scalar("SELECT $1::timestamptz")
            .bind(ts)
            .fetch_one(pool.pool())
            .await?;
        assert_eq!(echoed, ts);

        // Apply migrations and verify idempotency replay, mismatch, principal isolation, and purge.
        let migs = vec![idempotency_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let p1 = PrincipalId::parse("user-1")?;
        let p2 = PrincipalId::parse("user-2")?;
        let key = IdempotencyPolicy::REQUIRED_160_SAFE.parse_key("idem-key-1")?;
        let cmd1 = DemoCmd { amount: 100 };
        let cmd2 = DemoCmd { amount: 200 };

        let req1 = IdempotentTxRequest::new(
            &schema,
            IdempotencyPrincipal::Authenticated(&p1),
            "orders.create",
            &cmd1,
        )
        .with_idempotency_key(Some(&key))
        .with_config(IdempotentTxConfig::new().with_ttl(Duration::from_secs(60)));

        let mut runs = 0_u32;
        let exec1 = idempotent_write_tx(&pool, &req1, async |_tx| {
            runs += 1;
            Ok::<_, svrkit_pg::PgError>(IdempotencyReceipt::with_code(
                201,
                DemoRes {
                    ok: true,
                    attempt: runs,
                },
            ))
        })
        .await?;
        assert!(matches!(exec1, IdempotentExecution::Executed(_)));
        assert_eq!(runs, 1);

        // Same principal + same key + same payload -> Replayed without executing closure.
        let exec2 = idempotent_write_tx(&pool, &req1, async |_tx| {
            runs += 1;
            Ok::<_, svrkit_pg::PgError>(IdempotencyReceipt::with_code(
                201,
                DemoRes {
                    ok: true,
                    attempt: runs,
                },
            ))
        })
        .await?;
        assert!(matches!(exec2, IdempotentExecution::Replayed(_)));
        assert_eq!(runs, 1);

        // Same principal + same key + different payload -> Mismatch.
        let req_mismatch = IdempotentTxRequest::new(
            &schema,
            IdempotencyPrincipal::Authenticated(&p1),
            "orders.create",
            &cmd2,
        )
        .with_idempotency_key(Some(&key));
        let exec_mismatch = idempotent_write_tx(&pool, &req_mismatch, async |_tx| {
            Ok::<_, svrkit_pg::PgError>(IdempotencyReceipt::with_code(
                201,
                DemoRes {
                    ok: true,
                    attempt: 99,
                },
            ))
        })
        .await?;
        assert!(matches!(exec_mismatch, IdempotentExecution::Mismatch));

        // Different principal + same key -> isolated! Executes cleanly.
        let req_p2 = IdempotentTxRequest::new(
            &schema,
            IdempotencyPrincipal::Authenticated(&p2),
            "orders.create",
            &cmd2,
        )
        .with_idempotency_key(Some(&key));
        let exec_p2 = idempotent_write_tx(&pool, &req_p2, async |_tx| {
            Ok::<_, svrkit_pg::PgError>(IdempotencyReceipt::with_code(
                201,
                DemoRes {
                    ok: true,
                    attempt: 2,
                },
            ))
        })
        .await?;
        assert!(matches!(exec_p2, IdempotentExecution::Executed(_)));

        // Advance clock past TTL and purge expired receipts.
        let _ = clock.advance(Duration::from_secs(120));
        let mut conn = pool.pool().acquire().await?;
        let purged =
            purge_expired_idempotency_receipts(&mut conn, &schema, clock.now_ms(), 100).await?;
        assert!(purged >= 1);
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn outbox_claim_ordering_heartbeat_and_lease_lost_on_real_postgres()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pg_ob_{}", suffix.get(..10).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![outbox_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let topic = OutboxTopic::parse("orders.dispatch")?;
        let mut tx = pool.begin().await?;
        let spec_later = OutboxJobSpec::new(
            topic.clone(),
            serde_json::json!({ "seq": 2 }),
            EpochMs::from_millis(t0.as_millis() + 5_000),
        );
        let spec_earlier = OutboxJobSpec::new(topic.clone(), serde_json::json!({ "seq": 1 }), t0)
            .with_dedup_key("order-1:dispatch")?;

        let (id_later, out_later) = tx.outbox().enqueue(&spec_later).await?;
        assert_eq!(out_later, OutboxEnqueueOutcome::Enqueued);
        let (id_earlier, out_earlier) = tx.outbox().enqueue(&spec_earlier).await?;
        assert_eq!(out_earlier, OutboxEnqueueOutcome::Enqueued);

        // Deduplication inside same transaction returns existing ID.
        let (id_dup, out_dup) = tx.outbox().enqueue(&spec_earlier).await?;
        assert_eq!(id_dup, id_earlier);
        assert!(matches!(out_dup, OutboxEnqueueOutcome::Deduplicated { .. }));
        tx.commit().await?;

        let store = PgOutboxStore::new(pool.clone());
        let lease_dur = Duration::from_secs(30);

        // Claim at t0 + 10s returns jobs strictly ordered by (available_at, created_at, job_id).
        let claim_at = EpochMs::from_millis(t0.as_millis() + 10_000);
        let claimed = store
            .claim_batch("worker-a", 10, lease_dur, claim_at)
            .await?;
        assert_eq!(claimed.len(), 2);
        let first_job = claimed.first().ok_or("missing first claimed job")?;
        let second_job = claimed.get(1).ok_or("missing second claimed job")?;
        assert_eq!(first_job.id, id_earlier.to_string());
        assert_eq!(second_job.id, id_later.to_string());
        assert_eq!(first_job.status, OutboxStatus::Leased);

        // Owner can renew lease; wrong owner cannot.
        let renew_at = EpochMs::from_millis(claim_at.as_millis() + 5_000);
        assert!(
            store
                .renew_lease(&first_job.id, "worker-a", lease_dur, renew_at)
                .await?
        );
        assert!(
            !store
                .renew_lease(&first_job.id, "worker-b", lease_dur, renew_at)
                .await?
        );

        // After lease expires, worker-b reclaims second_job; zombie worker-a sees LeaseLost.
        let expired_at = EpochMs::from_millis(claim_at.as_millis() + 60_000);
        let reclaimed = store
            .claim_batch("worker-b", 10, lease_dur, expired_at)
            .await?;
        assert_eq!(reclaimed.len(), 2);

        assert!(
            !store
                .renew_lease(&second_job.id, "worker-a", lease_dur, expired_at)
                .await?
        );
        assert!(!store.ack(&second_job.id, "worker-a", expired_at).await?);
        let fail_action = store
            .fail(
                &second_job.id,
                "worker-a",
                "zombie worker failure",
                RetryClass::Transient,
                OutboxRetryPolicy::default(),
                expired_at,
            )
            .await?;
        assert_eq!(fail_action, OutboxFailureAction::LeaseLost);

        // Current owner worker-b acks cleanly.
        assert!(store.ack(&second_job.id, "worker-b", expired_at).await?);
        let loaded = store.load_job(id_later).await?.ok_or("missing acked job")?;
        assert_eq!(loaded.status, OutboxStatus::Completed);
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn audit_hash_chain_and_tamper_detection_on_real_postgres()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pg_au_{}", suffix.get(..10).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let pool = PgPoolHandle::connect(
        &url,
        PgPoolConfig::hardened(4, schema.clone()).with_clock(clock.clone()),
    )
    .await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![audit_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let principal = PrincipalId::parse("admin-1")?;
        let mut tx = pool
            .begin_with_isolation(
                svrkit_pg::PgTxIsolation::ReadCommitted,
                Some(principal),
                Some("corr-1"),
            )
            .await?;

        let d1 = AuditEntryDraft::new(
            "ledger:main",
            "entry.posted",
            "journal_entry",
            "je-1",
            serde_json::json!({ "amount": 500, "currency": "USD" }),
        )?;
        let e1 = tx.audit().append(&d1).await?;
        assert_eq!(e1.seq, 1);
        assert_eq!(e1.actor_id.as_deref(), Some("admin-1"));
        assert_eq!(e1.correlation_id.as_deref(), Some("corr-1"));

        let _ = clock.advance(Duration::from_secs(5));
        let d2 = AuditEntryDraft::new(
            "ledger:main",
            "entry.reversed",
            "journal_entry",
            "je-1",
            serde_json::json!({ "reason": "duplicate", "amount": 500 }),
        )?;
        let e2 = tx.audit().append(&d2).await?;
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let verified_count = tx.audit().verify_chain("ledger:main").await?;
        assert_eq!(verified_count, 2);
        tx.commit().await?;

        // Simulate tampering on a loaded snapshot and confirm detection.
        let mut read_tx = pool.begin_read().await?;
        let mut loaded = read_tx.audit().load_chain("ledger:main").await?;
        verify_audit_chain(&loaded)?;
        if let Some(first) = loaded.first_mut() {
            first.payload = serde_json::json!({ "amount": 999_999, "currency": "USD" });
        }
        assert!(matches!(
            verify_audit_chain(&loaded),
            Err(AuditChainTamperError::EntryHashMismatch { seq: 1, .. })
        ));
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

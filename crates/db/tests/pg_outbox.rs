#![cfg(feature = "postgres")]
//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for
//! `svrkit-db` PostgreSQL outbox.
//!
//! Run with `SVRKIT_TEST_PG_URL=postgres://... cargo test -p svrkit-db --features postgres --test pg_outbox -- --ignored`.

use std::time::Duration;

use sqlx::Executor as _;
use svrkit_core::runtime::EpochClock;
use svrkit_core::{EpochMs, RetryClass};
use svrkit_db::pg::{
    PgOutboxStore, PgOutboxTxExt as _, PgPoolConfig, PgPoolHandle, PgSchema, apply_migrations,
    pg_outbox_migration,
};
use svrkit_db::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus,
    OutboxStore as _, OutboxTopic,
};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn outbox_claim_ordering_heartbeat_and_lease_lost_on_real_postgres()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_ob_pg_{}", suffix.get(..10).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let t0 = EpochMs::from_millis(1_760_000_000_000);
    let clock = EpochClock::fixed(t0);

    let mut cfg = PgPoolConfig::hardened(4, schema.clone());
    cfg.clock = clock;
    let pool = PgPoolHandle::connect(&url, cfg).await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![pg_outbox_migration(&schema, 1)?];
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

        let (id_dup, out_dup) = tx.outbox().enqueue(&spec_earlier).await?;
        assert_eq!(id_dup, id_earlier);
        assert!(matches!(out_dup, OutboxEnqueueOutcome::Deduplicated { .. }));
        tx.commit().await?;

        let store = PgOutboxStore::new(pool.clone());
        let lease_dur = Duration::from_secs(30);
        let claim_at = EpochMs::from_millis(t0.as_millis() + 10_000);
        assert!(store.has_due_jobs(claim_at).await?);

        let claimed = store
            .claim_batch("worker-a", 10, lease_dur, claim_at)
            .await?;
        assert_eq!(claimed.len(), 2);
        let first_job = claimed.first().ok_or("missing first claimed job")?;
        let second_job = claimed.get(1).ok_or("missing second claimed job")?;
        assert_eq!(first_job.id, id_earlier.to_string());
        assert_eq!(second_job.id, id_later.to_string());
        assert_eq!(first_job.status, OutboxStatus::Leased);
        assert_eq!(first_job.attempts, 1);

        let renew_at = EpochMs::from_millis(claim_at.as_millis() + 5_000);
        assert!(
            store
                .renew_lease(
                    &first_job.id,
                    "worker-a",
                    first_job.attempts,
                    lease_dur,
                    renew_at,
                )
                .await?
        );
        assert!(
            !store
                .renew_lease(
                    &first_job.id,
                    "worker-b",
                    first_job.attempts,
                    lease_dur,
                    renew_at,
                )
                .await?
        );

        let expired_at = EpochMs::from_millis(claim_at.as_millis() + 60_000);
        let reclaimed = store
            .claim_batch("worker-b", 10, lease_dur, expired_at)
            .await?;
        assert_eq!(reclaimed.len(), 2);
        let reclaimed_second = reclaimed
            .iter()
            .find(|j| j.id == second_job.id)
            .ok_or("missing reclaimed second job")?;
        assert_eq!(reclaimed_second.attempts, 2);

        // Stale generation from worker-a AND stale generation on same worker_id are both fenced.
        assert!(
            !store
                .renew_lease(
                    &second_job.id,
                    "worker-a",
                    second_job.attempts,
                    lease_dur,
                    expired_at,
                )
                .await?
        );
        assert!(
            !store
                .ack(&second_job.id, "worker-a", second_job.attempts, expired_at)
                .await?
        );
        let fail_action = store
            .fail(
                &second_job.id,
                "worker-a",
                second_job.attempts,
                "zombie worker failure",
                RetryClass::Transient,
                OutboxRetryPolicy::default(),
                expired_at,
            )
            .await?;
        assert_eq!(fail_action, OutboxFailureAction::LeaseLost);

        // Same worker_id with stale generation (attempts=1 while current is 2) is also rejected.
        assert!(
            !store
                .renew_lease(&second_job.id, "worker-b", 1, lease_dur, expired_at)
                .await?
        );
        assert!(!store.ack(&second_job.id, "worker-b", 1, expired_at).await?);

        assert!(
            store
                .ack(
                    &second_job.id,
                    "worker-b",
                    reclaimed_second.attempts,
                    expired_at,
                )
                .await?
        );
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

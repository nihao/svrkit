//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for `svrkit-pg`.
//!
//! Run with `SVRKIT_TEST_PG_URL=postgres://... cargo test -p svrkit-pg --test postgres -- --ignored`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::Executor as _;
use svrkit_core::{
    Clock as _, EpochMs, IdempotencyPolicy, IdempotencyReceipt, IdempotentExecution, PrincipalId,
};
use svrkit_pg::{
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, PgPoolConfig, PgPoolHandle,
    PgSchema, PgTimestamptz, apply_migrations, idempotency_migration, idempotent_write_tx,
    purge_expired_idempotency_receipts,
};
use svrkit_runtime::EpochClock;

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

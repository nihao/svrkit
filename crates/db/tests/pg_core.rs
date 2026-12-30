#![cfg(feature = "postgres")]
//! Real-PostgreSQL `CatalogOnly` (`SET search_path = pg_catalog`) contract tests for `svrkit-db::pg`.
//!
//! Run with `SVRKIT_TEST_PG_URL=postgres://... cargo test -p svrkit-db --features postgres --test pg_core -- --ignored`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::Executor as _;
use svrkit_core::runtime::EpochClock;
use svrkit_core::{
    Clock as _, EpochMs, IdempotencyPolicy, IdempotencyPrincipal, IdempotencyReceipt,
    IdempotentExecution, IdempotentTxConfig, PrincipalId,
};
use svrkit_db::pg::{
    AuditChainTamperError, AuditEntryDraft, IdempotentTxRequest, PgAuditTxExt as _, PgPoolConfig,
    PgPoolHandle, PgSchema, PgTimestamptz, PgTxEnv as _, apply_migrations, audit_migration,
    idempotency_migration, idempotent_write_tx, purge_expired_idempotency_receipts,
    verify_audit_chain,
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

    let mut cfg = PgPoolConfig::hardened(4, schema.clone());
    cfg.clock = clock.clone();
    let pool = PgPoolHandle::connect(&url, cfg).await?;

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

        let mut tx_cfg = IdempotentTxConfig::default();
        tx_cfg.ttl = Duration::from_secs(60);
        let req1 = IdempotentTxRequest::new(
            &schema,
            IdempotencyPrincipal::Authenticated(&p1),
            "orders.create",
            &cmd1,
        )
        .with_idempotency_key(Some(&key))
        .with_config(tx_cfg);

        let mut runs = 0_u32;
        let exec1 = idempotent_write_tx(&pool, &req1, async |_tx| {
            runs += 1;
            Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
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
            Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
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
            Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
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
            Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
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
async fn audit_hash_chain_and_tamper_detection_on_real_postgres()
-> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pg_au_{}", suffix.get(..10).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let mut cfg = PgPoolConfig::hardened(4, schema.clone());
    cfg.clock = clock.clone();
    let pool = PgPoolHandle::connect(&url, cfg).await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let migs = vec![audit_migration(&schema, 1)?];
        let report = apply_migrations(&pool, &schema, &migs).await?;
        assert_eq!(report.newly_applied, vec![1]);

        let principal = PrincipalId::parse("admin-1")?;
        let mut tx = pool
            .begin_with_isolation(
                svrkit_db::pg::PgTxIsolation::ReadCommitted,
                Some(principal),
                Some("corr-1"),
            )
            .await?;

        let d1 = AuditEntryDraft::try_new(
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
        let d2 = AuditEntryDraft::try_new(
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

        // Simulate tampering on a loaded snapshot and confirm detection, and exercise bounded
        // segmented loading (`load_chain_segment`).
        let mut read_tx = pool.begin_read().await?;
        let seg1 = read_tx
            .audit()
            .load_chain_segment("ledger:main", 0, 1)
            .await?;
        assert_eq!(seg1.len(), 1);
        let seg2 = read_tx
            .audit()
            .load_chain_segment("ledger:main", 1, 10)
            .await?;
        assert_eq!(seg2.len(), 1);
        let seg1_first = seg1.first().ok_or("missing seg1 entry")?;
        svrkit_db::pg::verify_audit_chain_segment(&seg2, 2, &seg1_first.entry_hash)?;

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

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn repeatable_read_and_serializable_concurrent_key_collision_resolves_without_500()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    use tokio::sync::Barrier;

    let url = std::env::var("SVRKIT_TEST_PG_URL")?;
    let suffix = uuid::Uuid::now_v7().simple().to_string();
    let schema_name = format!("svrkit_pg_iso_{}", suffix.get(..10).unwrap_or("test"));
    let schema = PgSchema::parse(&schema_name)?;
    let clock = EpochClock::fixed(EpochMs::from_millis(1_760_000_000_000));

    let mut cfg = PgPoolConfig::hardened(4, schema.clone());
    cfg.clock = clock.clone();
    let pool = PgPoolHandle::connect(&url, cfg).await?;

    let create_schema = format!("CREATE SCHEMA {}", schema.quoted());
    pool.pool().execute(create_schema.as_str()).await?;

    let test_result: Result<(), Box<dyn std::error::Error>> = async {
        let items_table = schema.qualify_table("collision_items")?;
        let migs = vec![
            idempotency_migration(&schema, 1)?,
            svrkit_core::NamespacedMigration::new(
                2,
                "collision_items",
                format!(
                    "CREATE TABLE {items_table} (id SERIAL PRIMARY KEY, tag TEXT NOT NULL);"
                ),
            ),
        ];
        apply_migrations(&pool, &schema, &migs).await?;

        let principal = PrincipalId::parse("user-concurrent")?;
        for (idx, isolation) in [
            svrkit_db::pg::PgTxIsolation::RepeatableRead,
            svrkit_db::pg::PgTxIsolation::Serializable,
        ]
        .into_iter()
        .enumerate()
        {
            let key =
                IdempotencyPolicy::REQUIRED_160_SAFE.parse_key(&format!("idem-collision-{idx}"))?;
            let barrier = Arc::new(Barrier::new(2));
            let cmd = DemoCmd { amount: 777 };
            let mut tx_cfg = IdempotentTxConfig::default();
            tx_cfg.max_attempts = 1;

            let p1 = pool.clone();
            let s1 = schema.clone();
            let pr1 = principal.clone();
            let k1 = key.clone();
            let b1 = Arc::clone(&barrier);
            let tbl1 = items_table.clone();
            let h1 = tokio::spawn(async move {
                let req = IdempotentTxRequest::new(
                    &s1,
                    IdempotencyPrincipal::Authenticated(&pr1),
                    "collision.create",
                    &cmd,
                )
                .with_idempotency_key(Some(&k1))
                .with_isolation(isolation)
                .with_config(tx_cfg);
                idempotent_write_tx(&p1, &req, async move |tx| {
                    // Both transactions pass initial load_active_receipt before either inserts.
                    b1.wait().await;
                    let sql = format!("INSERT INTO {tbl1} (tag) VALUES ('t1-{idx}')");
                    sqlx::query(&sql)
                        .execute(tx.conn())
                        .await
                        .map_err(svrkit_db::pg::PgError::Database)?;
                    Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
                        201,
                        DemoRes {
                            ok: true,
                            attempt: 1,
                        },
                    ))
                })
                .await
            });

            let p2 = pool.clone();
            let s2 = schema.clone();
            let pr2 = principal.clone();
            let k2 = key.clone();
            let b2 = Arc::clone(&barrier);
            let tbl2 = items_table.clone();
            let h2 = tokio::spawn(async move {
                let cmd2 = DemoCmd { amount: 777 };
                let req = IdempotentTxRequest::new(
                    &s2,
                    IdempotencyPrincipal::Authenticated(&pr2),
                    "collision.create",
                    &cmd2,
                )
                .with_idempotency_key(Some(&k2))
                .with_isolation(isolation)
                .with_config(tx_cfg);
                idempotent_write_tx(&p2, &req, async move |tx| {
                    b2.wait().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let sql = format!("INSERT INTO {tbl2} (tag) VALUES ('t2-{idx}')");
                    sqlx::query(&sql)
                        .execute(tx.conn())
                        .await
                        .map_err(svrkit_db::pg::PgError::Database)?;
                    Ok::<_, svrkit_db::pg::PgError>(IdempotencyReceipt::with_code(
                        201,
                        DemoRes {
                            ok: true,
                            attempt: 2,
                        },
                    ))
                })
                .await
            });

            let r1 = h1.await??;
            let r2 = h2.await??;
            assert!(
                (r1.is_executed() && r2.is_replayed()) || (r1.is_replayed() && r2.is_executed()),
                "expected one Executed and one Replayed under {isolation:?}, got r1={r1:?}, r2={r2:?}"
            );
            assert_eq!(r1.receipt(), r2.receipt());
        }

        // Exactly 2 business rows committed (1 per isolation test; losing tx rolled back!).
        let count_sql = format!("SELECT COUNT(*) FROM {items_table}");
        let count: i64 = sqlx::query_scalar(&count_sql)
            .fetch_one(pool.pool())
            .await?;
        assert_eq!(count, 2);
        Ok(())
    }
    .await;

    let drop_schema = format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted());
    let _ = pool.pool().execute(drop_schema.as_str()).await;
    pool.close().await;
    test_result
}

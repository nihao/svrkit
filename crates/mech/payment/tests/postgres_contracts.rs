#![cfg(feature = "postgres")]
#![forbid(unsafe_code)]
//! Disposable PostgreSQL integration tests for `svrkit-payment` verifying `SELECT ... FOR UPDATE`
//! concurrent over-refund prevention and atomic `provider_event_id` deduplication.
//!
//! Run explicitly against a disposable database:
//! `SVRKIT_TEST_PG_URL=postgres://... cargo test --locked -p svrkit-payment --features postgres --test postgres_contracts -- --ignored`

use std::sync::Arc;

use svrkit_core::EpochMs;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_payment::{
    PaymentError, PgPaymentError, PgPaymentStore, ProviderChargeSnapshot, ProviderChargeStatus,
};
use svrkit_postgres::{PgPoolConfig, connect_pool, sqlx};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_payment_for_update_prevents_concurrent_over_refund() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL");
    let pool = connect_pool(&url, &PgPoolConfig::hardened(16))
        .await
        .expect("connect pg");

    let schema = format!(
        "svrkit_payment_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
            % 1_000_000_000
    );
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create schema");

    let store = Arc::new(PgPaymentStore::new(&schema).expect("store"));
    sqlx::raw_sql(&store.schema_ddl())
        .execute(&pool)
        .await
        .expect("ddl");

    let t0 = EpochMs::from_millis(1_700_000_000_000);
    let amt = NonNegativeMinorAmount::new(1_000).expect("1000");

    let mut tx = pool.begin().await.expect("tx");
    store
        .create_payment_intent(
            &mut tx,
            "pi-pg-1",
            "mtn-pg-1",
            "gw",
            CurrencyCode::CNY,
            amt,
            t0,
        )
        .await
        .expect("create");
    store
        .converge_payment(
            &mut tx,
            &ProviderChargeSnapshot {
                merchant_trade_no: "mtn-pg-1".to_owned(),
                provider_trade_no: Some("pgw-1".to_owned()),
                currency: CurrencyCode::CNY,
                amount: amt,
                status: ProviderChargeStatus::Succeeded,
                occurred_at: t0,
            },
            t0,
        )
        .await
        .expect("converge");
    tx.commit().await.expect("commit");

    // 8 concurrent transactions each attempt to refund 600 of a 1000 captured payment -> strictly 1 succeeds.
    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut tasks = Vec::new();
    for idx in 0..8_u32 {
        let pool = pool.clone();
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            let mut tx = pool.begin().await.expect("begin");
            let res = store
                .reserve_refund_intent(
                    &mut tx,
                    "pi-pg-1",
                    &format!("rf-pg-{idx}"),
                    &format!("mrn-pg-{idx}"),
                    NonNegativeMinorAmount::new(600).expect("600"),
                    EpochMs::from_millis(1_700_000_005_000),
                )
                .await;
            match res {
                Ok(_) => {
                    tx.commit().await.expect("commit");
                    Ok(())
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    Err(err)
                }
            }
        }));
    }

    let mut ok_count = 0usize;
    let mut rejected_count = 0usize;
    for t in tasks {
        match t.await.expect("join") {
            Ok(()) => ok_count += 1,
            Err(PgPaymentError::Payment(PaymentError::RefundExceedsCaptured { .. })) => {
                rejected_count += 1;
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(rejected_count, 7);

    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}

#[cfg(feature = "testing")]
#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_payment_pool_store_passes_shared_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL");
    let pool = connect_pool(&url, &PgPoolConfig::hardened(8))
        .await
        .expect("connect pg");

    let schema = format!(
        "svrkit_payment_port_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("time")
            .as_nanos()
            % 1_000_000_000
    );
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&pool)
        .await
        .expect("create schema");

    let raw = PgPaymentStore::new(&schema).expect("store");
    sqlx::raw_sql(&raw.schema_ddl())
        .execute(&pool)
        .await
        .expect("ddl");

    let store = svrkit_payment::PgPaymentPoolStore::new(pool.clone(), raw);
    svrkit_payment::testing::contract::run_payment_contract(&store)
        .await
        .expect("postgres payment store must pass shared contract");

    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
    pool.close().await;
}

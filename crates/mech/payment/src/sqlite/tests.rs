//! SQLite payment adapter unit and contract tests.

use std::sync::{Arc, Barrier};

use svrkit_core::EpochMs;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_sqlite::SqlitePool;

use crate::intent::{
    PaymentError, PaymentStatus, ProviderChargeSnapshot, ProviderChargeStatus, ProviderEventReceipt,
};

use super::*;

#[test]
fn sqlite_wal_prevents_concurrent_over_refund_and_deduplicates_provider_events() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("payments.db");
    let pool = SqlitePool::open_file(&db_path).expect("open wal");
    pool.migrate(&[SqlitePaymentStore::new().migration(1)])
        .expect("migrate");

    let t0 = EpochMs::from_millis(1_700_000_000_000);
    let amt = NonNegativeMinorAmount::new(1_000).expect("1000");

    pool.write_tx::<_, SqlitePaymentError, _>(|tx| {
        SqlitePaymentStore::create_payment_intent(
            tx,
            "pi-wal-1",
            "mtn-wal-1",
            "gw",
            CurrencyCode::CNY,
            amt,
            t0,
        )?;
        // Duplicate event deduplication in the same transaction.
        let first = SqlitePaymentStore::record_provider_event_once(tx, "gw", "evt-1", "sha-1", t0)?;
        assert_eq!(first, ProviderEventReceipt::FirstSeen);
        let dup = SqlitePaymentStore::record_provider_event_once(tx, "gw", "evt-1", "sha-1", t0)?;
        assert_eq!(dup, ProviderEventReceipt::Duplicate);

        let conv = SqlitePaymentStore::converge_payment(
            tx,
            &ProviderChargeSnapshot {
                merchant_trade_no: "mtn-wal-1".to_owned(),
                provider_trade_no: Some("pgw-1".to_owned()),
                currency: CurrencyCode::CNY,
                amount: amt,
                status: ProviderChargeStatus::Succeeded,
                occurred_at: t0,
            },
            t0,
        )?;
        assert_eq!(conv.next.status(), PaymentStatus::Succeeded);
        Ok(())
    })
    .expect("seed succeeded payment");

    // 8 concurrent threads each try to refund 600 of a 1000 payment -> strictly 1 succeeds!
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for idx in 0..8 {
        let pool = pool.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            pool.write_tx::<_, SqlitePaymentError, _>(|tx| {
                SqlitePaymentStore::reserve_refund_intent(
                    tx,
                    "pi-wal-1",
                    &format!("rf-{idx}"),
                    &format!("mrn-{idx}"),
                    NonNegativeMinorAmount::new(600).expect("600"),
                    EpochMs::from_millis(1_700_000_005_000),
                )
            })
        }));
    }

    let mut ok_count = 0usize;
    let mut over_refund_count = 0usize;
    for h in handles {
        match h.join().expect("thread") {
            Ok(_) => ok_count += 1,
            Err(SqlitePaymentError::Payment(PaymentError::RefundExceedsCaptured { .. })) => {
                over_refund_count += 1;
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert_eq!(ok_count, 1);
    assert_eq!(over_refund_count, 7);

    let final_payment = pool
        .read_tx::<_, SqlitePaymentError, _>(|tx| SqlitePaymentStore::load_payment(tx, "pi-wal-1"))
        .expect("read")
        .expect("exists");
    assert_eq!(final_payment.pending_refund_minor(), 600);
    assert_eq!(final_payment.refundable_minor(), 400);
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn sqlite_payment_pool_store_passes_shared_contract() {
    let pool = SqlitePool::open_in_memory().expect("pool");
    pool.migrate(&[SqlitePaymentStore::new().migration(1)])
        .expect("migrate");
    let store = SqlitePaymentPoolStore::new(pool);
    crate::testing::contract::run_payment_contract(&store)
        .await
        .expect("sqlite payment store must pass shared contract");
}

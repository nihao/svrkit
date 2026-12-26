#![cfg(feature = "postgres")]
#![forbid(unsafe_code)]
//! Disposable PostgreSQL integration tests for `svrkit-ledger` verifying deadlock-free ascending
//! `account_id` locking, double-entry conservation, and hold capture/release.
//!
//! Run explicitly against a disposable database:
//! `SVRKIT_TEST_PG_URL=postgres://... cargo test --locked -p svrkit-ledger --features postgres --test postgres_contracts -- --ignored`

use std::sync::Arc;

use svrkit_core::EpochMs;
use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
use svrkit_ledger::{
    AccountBalancePolicy, JournalDraft, NewLedgerAccount, NormalBalance, PgLedgerStore, PostingLine,
};
use svrkit_postgres::{PgPoolConfig, connect_pool, sqlx};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_ledger_concurrent_opposite_direction_postings_do_not_deadlock() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL");
    let pool = connect_pool(&url, &PgPoolConfig::hardened(16))
        .await
        .expect("connect pg");

    let schema = format!(
        "svrkit_ledger_test_{}",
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

    let store = Arc::new(PgLedgerStore::new(&schema).expect("store"));
    sqlx::raw_sql(&store.schema_ddl())
        .execute(&pool)
        .await
        .expect("ddl");

    let t0 = EpochMs::from_millis(1_700_000_000_000);
    let mut tx = pool.begin().await.expect("tx");
    store
        .create_account(
            &mut tx,
            &NewLedgerAccount::new(
                "acct:a",
                CurrencyCode::CNY,
                NormalBalance::Credit,
                AccountBalancePolicy::Unrestricted,
            )
            .expect("a"),
            t0,
        )
        .await
        .expect("create a");
    store
        .create_account(
            &mut tx,
            &NewLedgerAccount::new(
                "acct:b",
                CurrencyCode::CNY,
                NormalBalance::Credit,
                AccountBalancePolicy::Unrestricted,
            )
            .expect("b"),
            t0,
        )
        .await
        .expect("create b");
    tx.commit().await.expect("commit");

    // 10 concurrent opposite-direction postings (a->b and b->a) must never deadlock.
    let mut tasks = Vec::new();
    for i in 0..10_u32 {
        let pool = pool.clone();
        let store = Arc::clone(&store);
        tasks.push(tokio::spawn(async move {
            let amt = NonNegativeMinorAmount::new(100).expect("100");
            let lines = if i % 2 == 0 {
                vec![
                    PostingLine::debit("acct:a", amt).expect("d"),
                    PostingLine::credit("acct:b", amt).expect("c"),
                ]
            } else {
                vec![
                    PostingLine::debit("acct:b", amt).expect("d"),
                    PostingLine::credit("acct:a", amt).expect("c"),
                ]
            };
            let draft = JournalDraft::new(
                format!("j-{i}"),
                format!("jk-{i}"),
                CurrencyCode::CNY,
                lines,
                t0,
            );
            let mut tx = pool.begin().await.expect("begin");
            store.post_journal(&mut tx, &draft).await.expect("post");
            tx.commit().await.expect("commit");
        }));
    }
    for t in tasks {
        t.await.expect("join");
    }

    let mut verify_tx = pool.begin().await.expect("begin");
    let a = store
        .load_account(&mut verify_tx, "acct:a")
        .await
        .expect("load a")
        .expect("a");
    let b = store
        .load_account(&mut verify_tx, "acct:b")
        .await
        .expect("load b")
        .expect("b");
    assert_eq!(a.balance_minor(), 0);
    assert_eq!(b.balance_minor(), 0);
    verify_tx.rollback().await.expect("rollback");

    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
}

#[cfg(feature = "testing")]
#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_ledger_pool_store_passes_shared_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL");
    let pool = connect_pool(&url, &PgPoolConfig::hardened(8))
        .await
        .expect("connect pg");

    let schema = format!(
        "svrkit_ledger_port_{}",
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

    let raw = PgLedgerStore::new(&schema).expect("store");
    sqlx::raw_sql(&raw.schema_ddl())
        .execute(&pool)
        .await
        .expect("ddl");

    let store = svrkit_ledger::PgLedgerPoolStore::new(pool.clone(), raw);
    svrkit_ledger::testing::contract::run_ledger_contract(&store)
        .await
        .expect("postgres ledger store must pass shared contract");

    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
    pool.close().await;
}

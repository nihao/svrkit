//! PostgreSQL contract tests for [`svrkit_ledger::SqlLedgerPoolStore`], gated behind
//! `#[ignore]` and `SVRKIT_TEST_PG_URL`.

#![cfg(all(feature = "postgres", feature = "testing"))]

use svrkit_db::{Db, DbConfig, PgPoolConfig};
use svrkit_ledger::{SqlLedgerPoolStore, SqlLedgerStore};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_ledger_store_passes_shared_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_ledger_contract_{}", std::process::id());

    let admin = Db::connect_postgres(&url, PgPoolConfig::admin(2))
        .await
        .expect("admin connect");
    let pool = admin.as_postgres().expect("pg pool");
    svrkit_db::sqlx::raw_sql(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\";"))
        .execute(pool)
        .await
        .expect("create schema");

    let db = Db::connect(&DbConfig::new(url).with_app_schema(&schema))
        .await
        .expect("connect");
    db.migrate(&[SqlLedgerStore::new().migration(1)])
        .await
        .expect("migrate");

    let store = SqlLedgerPoolStore::new(db.clone());
    svrkit_ledger::testing::contract::run_ledger_contract(&store)
        .await
        .expect("PostgreSQL ledger store must pass shared contract");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_ledger_single_tx_combines_account_and_journal() {
    use svrkit_core::EpochMs;
    use svrkit_core::money::{CurrencyCode, NonNegativeMinorAmount};
    use svrkit_ledger::{
        AccountBalancePolicy, JournalDraft, NewLedgerAccount, NormalBalance, PostingLine,
    };

    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_ledger_tx_{}", std::process::id());

    let admin = Db::connect_postgres(&url, PgPoolConfig::admin(2))
        .await
        .expect("admin connect");
    let pool = admin.as_postgres().expect("pg pool");
    svrkit_db::sqlx::raw_sql(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\";"))
        .execute(pool)
        .await
        .expect("create schema");

    let db = Db::connect(&DbConfig::new(url).with_app_schema(&schema))
        .await
        .expect("connect");
    db.migrate(&[SqlLedgerStore::new().migration(1)])
        .await
        .expect("migrate");

    let now = EpochMs::from_millis(1_700_000_000_000);
    let mut tx = db.begin().await.expect("begin");
    SqlLedgerStore::create_account(
        &mut tx,
        &NewLedgerAccount::new(
            "cash",
            CurrencyCode::USD,
            NormalBalance::Debit,
            AccountBalancePolicy::Unrestricted,
        )
        .expect("cash spec"),
        now,
    )
    .await
    .expect("cash");
    SqlLedgerStore::create_account(
        &mut tx,
        &NewLedgerAccount::new(
            "rev",
            CurrencyCode::USD,
            NormalBalance::Credit,
            AccountBalancePolicy::Unrestricted,
        )
        .expect("rev spec"),
        now,
    )
    .await
    .expect("rev");
    let draft = JournalDraft::new(
        "j-1",
        "jk-1",
        CurrencyCode::USD,
        vec![
            PostingLine::debit("cash", NonNegativeMinorAmount::new(500).expect("amt"))
                .expect("debit"),
            PostingLine::credit("rev", NonNegativeMinorAmount::new(500).expect("amt"))
                .expect("credit"),
        ],
        now,
    );
    SqlLedgerStore::post_journal(&mut tx, &draft)
        .await
        .expect("post");
    tx.commit().await.expect("commit");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

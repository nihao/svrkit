//! PostgreSQL contract tests for [`svrkit_payment::SqlPaymentPoolStore`], gated behind
//! `#[ignore]` and `SVRKIT_TEST_PG_URL`.

#![cfg(all(feature = "postgres", feature = "testing"))]

use svrkit_db::{Db, DbConfig, PgPoolConfig};
use svrkit_payment::{SqlPaymentPoolStore, SqlPaymentStore};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_payment_store_passes_shared_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_payment_contract_{}", std::process::id());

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
    db.migrate(&[SqlPaymentStore::new().migration(1)])
        .await
        .expect("migrate");

    let store = SqlPaymentPoolStore::new(db.clone());
    svrkit_payment::testing::contract::run_payment_contract(&store)
        .await
        .expect("PostgreSQL payment store must pass shared contract");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_payment_provider_event_dedup_is_atomic() {
    use svrkit_core::EpochMs;
    use svrkit_payment::ProviderEventReceipt;

    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_payment_dedup_{}", std::process::id());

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
    db.migrate(&[SqlPaymentStore::new().migration(1)])
        .await
        .expect("migrate");

    let now = EpochMs::from_millis(1_700_000_000_000);
    let mut tx = db.begin().await.expect("begin");
    assert_eq!(
        SqlPaymentStore::record_provider_event_once(&mut tx, "stripe", "evt-1", "sha", now)
            .await
            .expect("first"),
        ProviderEventReceipt::FirstSeen
    );
    assert_eq!(
        SqlPaymentStore::record_provider_event_once(&mut tx, "stripe", "evt-1", "sha", now)
            .await
            .expect("dup"),
        ProviderEventReceipt::Duplicate
    );
    tx.commit().await.expect("commit");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

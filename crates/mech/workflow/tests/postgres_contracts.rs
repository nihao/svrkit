//! PostgreSQL contract test for [`svrkit_workflow::SqlWorkflowPoolStore`], gated behind
//! `#[ignore]` and `SVRKIT_TEST_PG_URL`.

#![cfg(all(feature = "postgres", feature = "testing"))]

use svrkit_db::{Db, DbConfig, PgPoolConfig};
use svrkit_workflow::{SqlWorkflowPoolStore, SqlWorkflowStore};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_workflow_store_passes_shared_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_wf_contract_{}", std::process::id());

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
    db.migrate(&[SqlWorkflowStore::new().migration(1)])
        .await
        .expect("migrate");

    let store = SqlWorkflowPoolStore::new(db.clone());
    svrkit_workflow::testing::contract::run_workflow_contract(&store)
        .await
        .expect("PostgreSQL workflow store must pass shared contract");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

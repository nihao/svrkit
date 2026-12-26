#![cfg(feature = "postgres")]
#![forbid(unsafe_code)]
//! Disposable PostgreSQL integration contract tests for `svrkit-workflow`.
//!
//! Run explicitly against a disposable database:
//! `SVRKIT_TEST_PG_URL=postgres://... cargo test --locked -p svrkit-workflow --features postgres,testing --test postgres_contracts -- --ignored`

use svrkit_postgres::{PgPoolConfig, connect_pool, sqlx};
use svrkit_workflow::{PgWorkflowPoolStore, PgWorkflowStore};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL"]
async fn pg_workflow_store_passes_shared_workflow_contract() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL");
    let pool = connect_pool(&url, &PgPoolConfig::hardened(8))
        .await
        .expect("connect pg");

    let schema = format!(
        "svrkit_workflow_test_{}",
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

    let raw = PgWorkflowStore::new(&schema).expect("store");
    sqlx::raw_sql(&raw.schema_ddl())
        .execute(&pool)
        .await
        .expect("ddl");

    let pool_store = PgWorkflowPoolStore::new(pool.clone(), raw);
    #[cfg(feature = "testing")]
    svrkit_workflow::testing::contract::run_workflow_contract(&pool_store)
        .await
        .expect("postgres workflow store must pass shared contract");
    #[cfg(not(feature = "testing"))]
    {
        let _ = pool_store;
    }

    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&pool)
        .await;
    pool.close().await;
}

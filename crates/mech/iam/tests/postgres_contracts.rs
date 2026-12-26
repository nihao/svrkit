//! PostgreSQL contract tests for [`svrkit_iam::sql::SqlIamPoolStore`], gated behind
//! `#[ignore]` and `SVRKIT_TEST_PG_URL`.

#![cfg(all(
    feature = "identity",
    feature = "access",
    feature = "postgres",
    feature = "testing"
))]

use svrkit_db::{Db, DbConfig, PgPoolConfig};
use svrkit_iam::sql::{SqlIamPoolStore, SqlIamStore};

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn postgres_iam_store_passes_shared_contracts() {
    let url = std::env::var("SVRKIT_TEST_PG_URL").expect("SVRKIT_TEST_PG_URL must be set");
    let schema = format!("svrkit_iam_contract_{}", std::process::id());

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
    let iam = SqlIamStore::new();
    db.migrate(&[iam.identity_migration(1), iam.authz_audit_migration(2)])
        .await
        .expect("migrate");

    let store = SqlIamPoolStore::new(db.clone());
    svrkit_iam::testing::contract::run_identity_contract(&store, &store)
        .await
        .expect("PG identity contract");
    svrkit_iam::testing::contract::run_audit_contract(&store)
        .await
        .expect("PG audit contract");

    db.close().await;
    svrkit_db::sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

//! Real PostgreSQL integration tests gated behind `#[ignore]` and `SVRKIT_TEST_PG_URL`.
//!
//! Run against a disposable test database via:
//! `SVRKIT_TEST_PG_URL="postgres://..." cargo test -p svrkit-db --all-features --test postgres -- --ignored`

#![cfg(feature = "postgres")]
#![expect(clippy::expect_used, reason = "PostgreSQL integration test assertions")]

use svrkit_core::{
    EpochMs, IdempotencyKey, IdempotencyReceipt, IdempotencyScope, IdempotentExecution,
    compute_payload_sha256_bytes, define_id_type,
};
use svrkit_db::{
    Db, DbConfig, DbError, DbIdempotencyStore, DbRow, FromDbRow, Migration, PgPoolConfig, query,
};

define_id_type!(pub PgItemId, PgItemTag);

#[derive(Debug, Clone, PartialEq, Eq)]
struct PgItem {
    id: PgItemId,
    title: String,
    created_at: EpochMs,
}

impl FromDbRow for PgItem {
    fn from_db_row(row: &DbRow) -> Result<Self, DbError> {
        Ok(Self {
            id: row.try_get("id")?,
            title: row.try_get("title")?,
            created_at: row.try_get("created_at_ms")?,
        })
    }
}

fn pg_test_url() -> String {
    std::env::var("SVRKIT_TEST_PG_URL")
        .expect("SVRKIT_TEST_PG_URL must be set for ignored PG tests")
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn pg_search_path_catalog_first_after_release_and_readiness() {
    let url = pg_test_url();
    let schema = format!("svrkit_db_test_{}", std::process::id());
    let admin = Db::connect_postgres(&url, PgPoolConfig::admin(2))
        .await
        .expect("admin connect");
    let pool = admin.as_postgres().expect("pg pool");
    sqlx::raw_sql(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\";"))
        .execute(pool)
        .await
        .expect("create schema");

    let cfg = DbConfig::new(url.clone()).with_app_schema(&schema);
    let db = Db::connect(&cfg).await.expect("connect with app_schema");
    db.check_ready().await.expect("readiness pinned");

    let mut tx = db.begin().await.expect("begin");
    let sp: String = query("SELECT pg_catalog.current_setting('search_path')")
        .fetch_scalar(&mut tx)
        .await
        .expect("search_path");
    assert_eq!(sp, format!("pg_catalog, \"{schema}\""));
    tx.commit().await.expect("commit");

    // Migrate and run unqualified DML inside controlled schema.
    let idem = DbIdempotencyStore::new();
    let items_m = Migration::new(
        2,
        "items",
        "CREATE TABLE IF NOT EXISTS pg_items (id TEXT PRIMARY KEY, title TEXT NOT NULL, created_at_ms BIGINT NOT NULL);",
    );
    db.migrate(&[idem.migration(1), items_m])
        .await
        .expect("migrate");

    let key = IdempotencyKey::parse_printable_128("pg-idem-1").expect("key");
    let cmd = "create-pg";
    let _digest = compute_payload_sha256_bytes(&cmd).expect("digest");
    let res = db
        .idempotent_tx(
            &IdempotencyScope::GLOBAL,
            "pg_item.create",
            Some(&key),
            &cmd,
            |tx| {
                Box::pin(async move {
                    query("INSERT INTO pg_items (id, title, created_at_ms) VALUES ($1, $2, $3)")
                        .bind(PgItemId::parse("pg-1").expect("id"))
                        .bind("hello-pg")
                        .bind(EpochMs::from_millis(999))
                        .execute(tx)
                        .await?;
                    Ok::<_, DbError>(IdempotencyReceipt::with_code(201, "pg-1".to_owned()))
                })
            },
        )
        .await
        .expect("exec");
    assert!(matches!(res, IdempotentExecution::Executed(_)));

    let mut rtx = db.begin_read().await.expect("read");
    let loaded: PgItem = query("SELECT id, title, created_at_ms FROM pg_items WHERE id = $1")
        .bind("pg-1")
        .fetch_one_as(&mut rtx)
        .await
        .expect("load");
    assert_eq!(loaded.title, "hello-pg");
    drop(rtx);

    db.close().await;
    sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("cleanup schema");
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn pg_strict_catalog_only_mode_pins_pg_catalog() {
    let url = pg_test_url();
    let cfg = DbConfig::new(url).with_strict_catalog_only(true);
    let db = Db::connect(&cfg).await.expect("connect strict");
    db.check_ready().await.expect("ready");
    let mut tx = db.begin().await.expect("begin");
    let sp: String = query("SELECT pg_catalog.current_setting('search_path')")
        .fetch_scalar(&mut tx)
        .await
        .expect("sp");
    assert_eq!(sp, "pg_catalog");
    tx.commit().await.expect("commit");
    db.close().await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn pg_after_release_evicts_tainted_search_path_connection() {
    let url = pg_test_url();
    let cfg = DbConfig::new(url).with_strict_catalog_only(true);
    let db = Db::connect(&cfg).await.expect("connect");
    let pool = db.as_postgres().expect("pg");
    {
        let mut conn = pool.acquire().await.expect("acquire");
        sqlx::query("SET search_path = public")
            .execute(&mut *conn)
            .await
            .expect("taint");
    }
    // Next acquire must get a fresh connection pinned back to pg_catalog.
    db.check_ready().await.expect("fresh connection pinned");
    db.close().await;
}

#[cfg(feature = "outbox")]
#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn pg_outbox_skip_locked_lifecycle() {
    use std::time::Duration;
    use svrkit_core::outbox::{OutboxEnqueueOutcome, OutboxJobSpec, OutboxTopic};
    use svrkit_db::{DbOutboxStore, outbox_jobs_migration};

    let url = pg_test_url();
    let schema = format!("svrkit_outbox_test_{}", std::process::id());
    let admin = Db::connect_postgres(&url, PgPoolConfig::admin(2))
        .await
        .expect("admin");
    let pool = admin.as_postgres().expect("pg");
    sqlx::raw_sql(&format!("CREATE SCHEMA IF NOT EXISTS \"{schema}\";"))
        .execute(pool)
        .await
        .expect("create schema");

    let db = Db::connect(&DbConfig::new(url).with_app_schema(&schema))
        .await
        .expect("connect");
    db.migrate(&[outbox_jobs_migration(1)])
        .await
        .expect("migrate");

    let now = EpochMs::from_millis(1_700_000_000_000);
    let spec = OutboxJobSpec::new(
        OutboxTopic::parse("pg.event").expect("topic"),
        serde_json::json!({"ok": true}),
        now,
    )
    .with_dedup_key("dedup-pg-1")
    .expect("dedup");

    let mut tx = db.begin().await.expect("begin");
    assert_eq!(
        DbOutboxStore::enqueue(&mut tx, "pg-job-1", &spec, now)
            .await
            .expect("enq"),
        OutboxEnqueueOutcome::Enqueued
    );
    tx.commit().await.expect("commit");

    let mut tx2 = db.begin().await.expect("begin2");
    let claimed = DbOutboxStore::claim_batch(&mut tx2, "pg-w1", 4, Duration::from_secs(30), now)
        .await
        .expect("claim");
    assert_eq!(claimed.len(), 1);
    assert!(
        DbOutboxStore::ack(&mut tx2, "pg-job-1", "pg-w1", now)
            .await
            .expect("ack")
    );
    tx2.commit().await.expect("commit2");

    db.close().await;
    sqlx::raw_sql(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE;"))
        .execute(pool)
        .await
        .expect("drop schema");
    admin.close().await;
}

#[tokio::test]
#[ignore = "requires SVRKIT_TEST_PG_URL pointing to a disposable PostgreSQL database"]
async fn pg_read_tx_rejects_writes() {
    let url = pg_test_url();
    let cfg = DbConfig::new(url).with_strict_catalog_only(true);
    let db = Db::connect(&cfg).await.expect("connect");
    let mut rtx = db.begin_read().await.expect("begin_read");
    let err = query("CREATE TEMP TABLE should_fail (id INT)")
        .execute(&mut rtx)
        .await
        .expect_err("READ ONLY snapshot must reject DDL");
    assert!(matches!(err, DbError::Database(_)));
    db.close().await;
}

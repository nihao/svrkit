#![forbid(unsafe_code)]
//! Modular FCIS (`3+1` vertical slice) API example over unified `svrkit::db` (`sqlx 0.8`),
//! seamlessly switching between `sqlite::memory:`, `sqlite://app.db` (WAL 1W+NR), and
//! `postgres://...` via `DATABASE_URL` with zero business-code changes:
//! - `model.rs`: pure `decide_*` rules, `ItemId`, and `EpochMs` (zero SQL/HTTP coupling)
//! - `commands.rs`: atomic `DbIdempotencyStore::execute_optional` + route-scoped
//!   `IdempotencyMismatchPolicy` + `If-Match` optimistic locking + `.into_api()?`
//! - `queries.rs`: `Path<ItemId>` + `CursorQuery<ItemCursor, 20, 50>` zero-boilerplate pagination

mod commands;
mod model;
mod queries;

use std::net::SocketAddr;
use std::time::Duration;

use axum::routing::{get, patch, post};
use svrkit::core::IdempotencyPolicy;
use svrkit::db::{Db, DbConfig, DbIdempotencyStore, Migration};
use svrkit::http::IdempotencyMismatchPolicy;
use svrkit::prelude::*;
use svrkit::runtime::EpochClock;

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub clock: EpochClock,
}

fn migrations() -> Vec<Migration> {
    vec![
        DbIdempotencyStore::new().migration(1),
        Migration::new(
            2,
            "create_items",
            "CREATE TABLE items (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                version BIGINT NOT NULL,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            );
            CREATE INDEX idx_items_created_id ON items (created_at_ms ASC, id ASC);",
        ),
    ]
}

fn configure_app(
    app: RouterBuilder<AppState>,
    readiness: &ReadinessRegistry,
    mismatch_policy: IdempotencyMismatchPolicy,
) -> RouterBuilder<AppState> {
    let items_group = RouteGroup::new("/v1")
        .with_max_body_bytes(Some(64 * 1024))
        .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
        .with_idempotency_mismatch_policy(mismatch_policy)
        .route(
            "/items",
            post(commands::create_item).get(queries::list_items),
        )
        .route("/items/{id}", get(queries::get_item))
        .route("/items/{id}", patch(commands::rename_item));

    app.with_health("modular-fcis-api", env!("CARGO_PKG_VERSION"), readiness)
        .group(items_group)
        .with_problem_policy(ProblemPolicy::new("urn:example:problem:"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = "127.0.0.1:8081".parse()?;
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned());
    let db = Db::connect(&DbConfig::new(db_url)).await?;
    db.migrate(&migrations()).await?;

    Server::new(bind)
        .with_drain_timeout(Duration::from_secs(5))
        .run(move |ctx| async move {
            let state = AppState {
                db,
                clock: EpochClock::system(),
            };
            let router = configure_app(
                RouterBuilder::new(),
                &ctx.readiness,
                IdempotencyMismatchPolicy::Rejected422,
            )
            .build_with_state(state);
            Ok::<_, String>(ServerParts::from_router(router))
        })
        .await?;

    Ok(())
}

#[cfg(all(test, feature = "testing"))]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;
    use svrkit::db::DbQuery;
    use svrkit::testing::{TestClient, TestContext};

    use crate::model::Item;
    use crate::queries::ListItemsResponse;

    use super::*;

    async fn setup_host(
        mismatch_policy: IdempotencyMismatchPolicy,
    ) -> (TestContext, TestClient, Db) {
        let ctx = TestContext::new(1_760_000_000_000);
        let db = ctx.open_in_memory_db().await.expect("in-memory sqlite");
        db.migrate(&migrations()).await.expect("migrate");
        {
            let mut tx = db.begin().await.expect("begin audit trigger tx");
            tx.execute(DbQuery::new(
                "CREATE TABLE test_insert_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id TEXT NOT NULL)",
            ))
            .await
            .expect("create audit table");
            tx.execute(DbQuery::new(
                "CREATE TRIGGER trg_items_insert_audit AFTER INSERT ON items \
                 BEGIN INSERT INTO test_insert_audit (item_id) VALUES (NEW.id); END",
            ))
            .await
            .expect("create audit trigger");
            tx.commit().await.expect("commit audit trigger");
        }

        let state = AppState {
            db: db.clone(),
            clock: ctx.clock().clone(),
        };
        let client =
            ctx.build_app(|ctx, app| (state, configure_app(app, ctx.readiness(), mismatch_policy)));
        (ctx, client, db)
    }

    async fn count_rows(db: &Db, table: &str) -> i64 {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let mut tx = db.begin_read().await.expect("begin read");
        tx.fetch_one(DbQuery::new(&sql))
            .await
            .expect("count rows")
            .try_get_at(0)
            .expect("i64 count")
    }

    #[tokio::test]
    async fn idempotent_create_replays_identical_requests_and_rejects_payload_mismatch_422() {
        let (_ctx, client, db) = setup_host(IdempotencyMismatchPolicy::Rejected422).await;

        let created = client
            .post_json("/v1/items", &json!({ "id": "ord-1", "title": "First" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await;
        created.assert_status(StatusCode::CREATED);
        assert_eq!(created.etag(), Some("\"v1\""));
        assert_eq!(created.header_str("location"), Some("/v1/items/ord-1"));
        assert!(!created.is_idempotency_replayed());
        let first_item: Item = created.json().expect("item json");
        assert_eq!(count_rows(&db, "items").await, 1);
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);

        // Exact retry replays original 201 + body with Idempotency-Replayed: true and 0 extra writes.
        let replayed = client
            .post_json("/v1/items", &json!({ "id": "ord-1", "title": "First" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await;
        replayed.assert_status(StatusCode::CREATED);
        assert!(replayed.is_idempotency_replayed());
        let replay_item: Item = replayed.json().expect("replay json");
        assert_eq!(replay_item, first_item);
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);

        // Same key with tampered title fails closed (422) without executing side effects.
        client
            .post_json("/v1/items", &json!({ "id": "ord-1", "title": "Tampered" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await
            .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED");

        // Same key with a distinct resource ID also fails closed (422) and never inserts `ord-2`.
        client
            .post_json("/v1/items", &json!({ "id": "ord-2", "title": "Second" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await
            .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED");
        assert_eq!(count_rows(&db, "items").await, 1);
        assert_eq!(count_rows(&db, "idempotency_receipts").await, 1);
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);

        client
            .get("/v1/items/ord-2")
            .send()
            .await
            .assert_problem(StatusCode::NOT_FOUND, "ITEM_NOT_FOUND");

        // Original persisted item and stored idempotency receipt remain intact.
        let fetched: Item = client
            .get("/v1/items/ord-1")
            .send()
            .await
            .assert_status(StatusCode::OK)
            .json()
            .expect("persisted item");
        assert_eq!(fetched, first_item);
        db.close().await;
    }

    #[tokio::test]
    async fn idempotency_mismatch_policy_maps_same_key_different_params_to_409_conflict() {
        let (_ctx, client, db) = setup_host(IdempotencyMismatchPolicy::Conflict409).await;

        let created = client
            .post_json("/v1/items", &json!({ "id": "ord-10", "title": "Alpha" }))
            .expect("json")
            .idempotency_key("idem-409")
            .send()
            .await;
        created.assert_status(StatusCode::CREATED);
        let original: Item = created.json().expect("original item");
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);

        // Same key with different parameters returns 409 Conflict and triggers zero side effects.
        client
            .post_json("/v1/items", &json!({ "id": "ord-11", "title": "Beta" }))
            .expect("json")
            .idempotency_key("idem-409")
            .send()
            .await
            .assert_problem(StatusCode::CONFLICT, "IDEMPOTENCY_KEY_REUSED");
        assert_eq!(count_rows(&db, "items").await, 1);
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);

        // Original request still replays cleanly after the rejected mismatch.
        let replayed = client
            .post_json("/v1/items", &json!({ "id": "ord-10", "title": "Alpha" }))
            .expect("json")
            .idempotency_key("idem-409")
            .send()
            .await;
        replayed.assert_status(StatusCode::CREATED);
        assert!(replayed.is_idempotency_replayed());
        assert_eq!(replayed.json::<Item>().expect("replayed item"), original);
        assert_eq!(count_rows(&db, "test_insert_audit").await, 1);
        db.close().await;
    }

    #[tokio::test]
    async fn if_match_optimistic_lock_rejects_missing_stale_and_concurrent_writes() {
        let (ctx, client, db) = setup_host(IdempotencyMismatchPolicy::Rejected422).await;

        client
            .post_json("/v1/items", &json!({ "id": "doc-1", "title": "v1" }))
            .expect("json")
            .send()
            .await
            .assert_status(StatusCode::CREATED);

        // Missing If-Match -> 428 Precondition Required.
        client
            .patch_json("/v1/items/doc-1", &json!({ "title": "no-header" }))
            .expect("json")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_REQUIRED, "PRECONDITION_REQUIRED");

        // Concurrent writers racing on version 1: exactly one succeeds (200) and one gets 412.
        ctx.advance_clock(Duration::from_secs(1));
        let req_a = client
            .patch_json("/v1/items/doc-1", &json!({ "title": "writer-a" }))
            .expect("json")
            .if_match_version(1)
            .send();
        let req_b = client
            .patch_json("/v1/items/doc-1", &json!({ "title": "writer-b" }))
            .expect("json")
            .if_match_version(1)
            .send();
        let (res_a, res_b) = tokio::join!(req_a, req_b);
        let mut statuses = [res_a.status(), res_b.status()];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::PRECONDITION_FAILED],
            "exactly one concurrent writer must win version 1"
        );

        // Stale version 1 after version 2 committed -> 412 VERSION_CONFLICT.
        client
            .patch_json("/v1/items/doc-1", &json!({ "title": "stale" }))
            .expect("json")
            .if_match_version(1)
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "VERSION_CONFLICT");

        // Matching version 2 succeeds -> ETag "v3" and persists.
        let v3 = client
            .patch_json("/v1/items/doc-1", &json!({ "title": "final" }))
            .expect("json")
            .if_match_version(2)
            .send()
            .await;
        v3.assert_status(StatusCode::OK);
        assert_eq!(v3.etag(), Some("\"v3\""));

        let persisted = client.get("/v1/items/doc-1").send().await;
        persisted.assert_status(StatusCode::OK);
        assert_eq!(persisted.etag(), Some("\"v3\""));
        let item: Item = persisted.json().expect("persisted item");
        assert_eq!(item.title, "final");
        assert_eq!(item.version, 3);
        db.close().await;
    }

    #[tokio::test]
    async fn cursor_pagination_traverses_all_items_deterministically() {
        let (ctx, client, db) = setup_host(IdempotencyMismatchPolicy::Rejected422).await;

        for idx in 1..=5 {
            ctx.advance_clock(Duration::from_millis(10));
            client
                .post_json(
                    "/v1/items",
                    &json!({ "id": format!("item-{idx}"), "title": format!("Title {idx}") }),
                )
                .expect("json")
                .send()
                .await
                .assert_status(StatusCode::CREATED);
        }

        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let uri = match &cursor {
                Some(tok) => format!("/v1/items?limit=2&cursor={tok}"),
                None => "/v1/items?limit=2".to_owned(),
            };
            let page: ListItemsResponse = client
                .get(&uri)
                .send()
                .await
                .assert_status(StatusCode::OK)
                .json()
                .expect("page json");
            assert!(page.items.len() <= 2);
            collected.extend(page.items.into_iter().map(|i| i.id.as_str().to_owned()));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        assert_eq!(
            collected,
            vec!["item-1", "item-2", "item-3", "item-4", "item-5"]
        );
        db.close().await;
    }
}

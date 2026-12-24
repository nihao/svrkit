#![forbid(unsafe_code)]
//! Modular FCIS (`3+1` vertical slice) API example combining:
//! - `model.rs`: pure `decide_*` rules and strong typed IDs
//! - `commands.rs`: atomic SQLite idempotency + `If-Match` optimistic locking
//! - `queries.rs`: read-only views and bounded keyset cursor pagination

mod commands;
mod model;
mod queries;

use std::net::SocketAddr;
use std::time::Duration;

use axum::routing::{get, patch, post};
use svrkit::db_sqlite::{Migration, SqlitePool, idempotency_records_migration};
use svrkit::prelude::*;

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub clock: EpochClock,
}

fn migrations() -> Vec<Migration> {
    vec![
        idempotency_records_migration(1),
        Migration::new(
            2,
            "create_items",
            "CREATE TABLE items (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                version INTEGER NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            CREATE INDEX idx_items_created_id ON items (created_at_ms ASC, id ASC);",
        ),
    ]
}

fn build_app(state: AppState, observation: ObservationConfig) -> axum::Router {
    let items_group = RouteGroup::new("/v1")
        .with_max_body_bytes(Some(64 * 1024))
        .with_idempotency_policy(IdempotencyPolicy::OPTIONAL_128_PRINTABLE)
        .route(
            "/items",
            post(commands::create_item).get(queries::list_items),
        )
        .route("/items/{id}", get(queries::get_item))
        .route("/items/{id}", patch(commands::rename_item));

    AppBuilder::new()
        .group(items_group)
        .with_problem_policy(ProblemPolicy::new("urn:example:problem:"))
        .with_stack(HttpStack::default())
        .with_observation(observation)
        .build_with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind: SocketAddr = "127.0.0.1:8081".parse()?;
    let pool = SqlitePool::open_in_memory()?;
    pool.migrate(&migrations())?;

    let state = AppState {
        pool,
        clock: EpochClock::system(),
    };

    ServerHost::new(bind)
        .with_drain_timeout(Duration::from_secs(5))
        .run_build(move |_ctx| async move {
            let router = build_app(state, ObservationConfig::new());
            Ok(HostBuild::new(router, TaskSupervisor::<String>::new()))
        })
        .await?;

    Ok(())
}

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use crate::model::Item;
    use crate::queries::ListItemsResponse;

    use super::*;

    fn setup_host() -> (TestContext, TestHost) {
        let ctx = TestContext::new(1_760_000_000_000);
        let pool = SqlitePool::open_in_memory().expect("in-memory sqlite");
        pool.migrate(&migrations()).expect("migrate");
        let state = AppState {
            pool,
            clock: ctx.clock().clone(),
        };
        let host = ctx.build_router(|_ctx, obs| build_app(state, obs));
        (ctx, host)
    }

    #[tokio::test]
    async fn idempotent_create_replays_identical_requests_and_rejects_payload_mismatch() {
        let (_ctx, host) = setup_host();

        let created = host
            .post_json("/v1/items", &json!({ "id": "ord-1", "title": "First" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await;
        created.assert_status(StatusCode::CREATED);
        assert_eq!(created.etag(), Some("\"v1\""));
        assert!(!created.is_idempotency_replayed());
        let first_item: Item = created.json().expect("item json");

        // Exact retry replays original 201 + body with Idempotency-Replayed: true.
        let replayed = host
            .post_json("/v1/items", &json!({ "id": "ord-1", "title": "First" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await;
        replayed.assert_status(StatusCode::CREATED);
        assert!(replayed.is_idempotency_replayed());
        let replay_item: Item = replayed.json().expect("replay json");
        assert_eq!(replay_item, first_item);

        // Reusing the same idempotency key with a different payload fails closed (422).
        host.post_json("/v1/items", &json!({ "id": "ord-1", "title": "Tampered" }))
            .expect("json")
            .idempotency_key("idem-ord-1")
            .send()
            .await
            .assert_problem(StatusCode::UNPROCESSABLE_ENTITY, "IDEMPOTENCY_KEY_REUSED");
    }

    #[tokio::test]
    async fn if_match_optimistic_lock_rejects_missing_stale_and_concurrent_writes() {
        let (ctx, host) = setup_host();

        host.post_json("/v1/items", &json!({ "id": "doc-1", "title": "v1" }))
            .expect("json")
            .send()
            .await
            .assert_status(StatusCode::CREATED);

        // Missing If-Match -> 428 Precondition Required.
        host.patch_json("/v1/items/doc-1", &json!({ "title": "no-header" }))
            .expect("json")
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_REQUIRED, "PRECONDITION_REQUIRED");

        // Concurrent writers racing on version 1: exactly one succeeds (200) and one gets 412.
        ctx.advance_clock(Duration::from_secs(1));
        let req_a = host
            .patch_json("/v1/items/doc-1", &json!({ "title": "writer-a" }))
            .expect("json")
            .if_match_version(1)
            .send();
        let req_b = host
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
        host.patch_json("/v1/items/doc-1", &json!({ "title": "stale" }))
            .expect("json")
            .if_match_version(1)
            .send()
            .await
            .assert_problem(StatusCode::PRECONDITION_FAILED, "VERSION_CONFLICT");

        // Matching version 2 succeeds -> ETag "v3".
        let v3 = host
            .patch_json("/v1/items/doc-1", &json!({ "title": "final" }))
            .expect("json")
            .if_match_version(2)
            .send()
            .await;
        v3.assert_status(StatusCode::OK);
        assert_eq!(v3.etag(), Some("\"v3\""));
    }

    #[tokio::test]
    async fn cursor_pagination_traverses_all_items_deterministically() {
        let (ctx, host) = setup_host();

        for idx in 1..=5 {
            ctx.advance_clock(Duration::from_millis(10));
            host.post_json(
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
            let page: ListItemsResponse = host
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
    }
}

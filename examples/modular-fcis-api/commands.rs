//! Thin imperative command shell: atomic SQLite idempotency + `If-Match` optimistic locking.
//!
//! All database work executes synchronously inside `SqlitePool::write_tx_async` so write locks
//! are never held across `.await` points. SQLite returns protocol-agnostic `IdempotentExecution`
//! outcomes, and the HTTP handler boundary projects `Mismatch` via `IdempotencyMismatchPolicy`.

use axum::extract::State;
use axum::http::StatusCode;
use svrkit::axum::request::{IfMatchVersion, OptionalIdempotencyKey, ParsedJson, Path};
use svrkit::axum::response::ReplyWithEtag;
use svrkit::core::{DataIntegrityError, EpochMs, IdempotencyScope, compute_payload_sha256_bytes};
use svrkit::http::format_version_etag;
use svrkit::prelude::*;
use svrkit::sqlite::rusqlite::{OptionalExtension as _, Transaction, params};
use svrkit::sqlite::{
    IdempotentExecution, SqliteError, SqliteIdempotencyReceipt, SqliteIdempotencyStore,
};

use crate::AppState;
use crate::model::{
    CreateItemCommand, CreateItemRequest, Item, ItemId, RenameItemCommand, RenameItemRequest,
    decide_create, decide_rename,
};

const CREATE_OPERATION: &str = "POST /v1/items";

fn load_item_in_tx(tx: &Transaction<'_>, id: &ItemId) -> Result<Option<Item>, ApplicationError> {
    let row = tx
        .query_row(
            "SELECT id, title, version, created_at_ms, updated_at_ms FROM items WHERE id = ?1",
            params![id.as_str()],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()
        .map_err(|err| ApplicationError::from(SqliteError::from(err)))?;

    let Some((raw_id, title, raw_version, created_at_ms, updated_at_ms)) = row else {
        return Ok(None);
    };
    let parsed_id = ItemId::parse(&raw_id)
        .map_err(|err| DataIntegrityError::new("items", "id", err.to_string()))?;
    let version = u64::try_from(raw_version)
        .map_err(|_| DataIntegrityError::new("items", "version", "negative version"))?;

    Ok(Some(Item {
        id: parsed_id,
        title,
        version,
        created_at_ms,
        updated_at_ms,
    }))
}

fn insert_item_in_tx(tx: &Transaction<'_>, item: &Item) -> Result<(), ApplicationError> {
    let version = i64::try_from(item.version)
        .map_err(|_| ApplicationError::internal("INTERNAL_ERROR", "item version overflow"))?;
    tx.execute(
        "INSERT INTO items (id, title, version, created_at_ms, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            item.id.as_str(),
            &item.title,
            version,
            item.created_at_ms,
            item.updated_at_ms,
        ],
    )
    .map_err(|err| ApplicationError::from(SqliteError::from(err)))?;
    Ok(())
}

/// `POST /v1/items` — atomic idempotent creation returning `201 Created` + `ETag: "v1"`.
pub async fn create_item(
    State(state): State<AppState>,
    OptionalIdempotencyKey(idem_key): OptionalIdempotencyKey,
    parsed: ParsedJson<CreateItemRequest, CreateItemCommand>,
) -> Result<ReplyWithEtag<Item>, ApiError> {
    let cmd = parsed.into_inner();
    let digest = compute_payload_sha256_bytes(&cmd)
        .map_err(|err| ApiError::new(ApplicationError::internal_with_source(err)))?;
    let now_ms = state.clock.now_millis();

    let execution = state
        .pool
        .write_tx_async(move |tx| {
            let store = SqliteIdempotencyStore::new();
            let work = |tx: &Transaction<'_>| {
                let existing = load_item_in_tx(tx, &cmd.id)?;
                let created = decide_create(&cmd, existing.as_ref(), now_ms)?;
                insert_item_in_tx(tx, &created)?;
                Ok::<_, ApplicationError>(SqliteIdempotencyReceipt::with_code(
                    StatusCode::CREATED.as_u16(),
                    created,
                ))
            };
            match idem_key.as_ref() {
                Some(key) => store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    key,
                    &digest,
                    EpochMs::from_millis(now_ms),
                    work,
                ),
                None => Ok(IdempotentExecution::Executed(work(tx)?)),
            }
        })
        .await
        .map_err(ApiError::new)?;

    let (receipt, replayed) = match execution {
        IdempotentExecution::Executed(receipt) => (receipt, false),
        IdempotentExecution::Replayed(receipt) => (receipt, true),
        IdempotentExecution::Mismatch => {
            return Err(ApiError::new(
                state.idempotency_mismatch_policy.to_application_error(),
            ));
        }
    };

    let status = StatusCode::from_u16(receipt.code).unwrap_or(StatusCode::CREATED);
    let item = receipt.payload;
    let location = format!("/v1/items/{}", item.id);
    let etag = format_version_etag(item.version);
    Ok(ReplyWithEtag::new(status, item, etag)
        .with_location(location)
        .with_idempotency_replayed(replayed))
}

/// `PATCH /v1/items/{id}` — optimistic-locked rename requiring `If-Match: "v<N>"`.
pub async fn rename_item(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
    IfMatchVersion(expected_version): IfMatchVersion,
    parsed: ParsedJson<RenameItemRequest, RenameItemCommand>,
) -> Result<ReplyWithEtag<Item>, ApiError> {
    let cmd = parsed.into_inner();
    let item_id = ItemId::parse(&raw_id).map_err(|err| {
        ApiError::new(
            ApplicationError::bad_request("INVALID_ITEM_ID", "Invalid item identifier")
                .with_detail(err.to_string()),
        )
    })?;
    let now_ms = state.clock.now_millis();

    let updated = state
        .pool
        .write_tx_async(move |tx| {
            let existing = load_item_in_tx(tx, &item_id)?;
            let next = decide_rename(existing.as_ref(), expected_version, &cmd, now_ms)?;
            let next_v = i64::try_from(next.version).map_err(|_| {
                ApplicationError::internal("INTERNAL_ERROR", "item version overflow")
            })?;
            let expected_v = i64::try_from(expected_version).map_err(|_| {
                ApplicationError::internal("INTERNAL_ERROR", "expected version overflow")
            })?;

            let rows = tx
                .execute(
                    "UPDATE items
                     SET title = ?1, version = ?2, updated_at_ms = ?3
                     WHERE id = ?4 AND version = ?5",
                    params![
                        &next.title,
                        next_v,
                        next.updated_at_ms,
                        next.id.as_str(),
                        expected_v,
                    ],
                )
                .map_err(|err| ApplicationError::from(SqliteError::from(err)))?;
            if rows != 1 {
                return Err(ApplicationError::precondition_failed(
                    "VERSION_CONFLICT",
                    "Item was concurrently modified",
                ));
            }
            Ok::<_, ApplicationError>(next)
        })
        .await
        .map_err(ApiError::new)?;

    let version = updated.version;
    Ok(ReplyWithEtag::ok_version(updated, version))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use svrkit::http::{IdempotencyMismatchPolicy, status_code};
    use svrkit::sqlite::SqlitePool;

    use crate::migrations;

    use super::*;

    #[test]
    fn sqlite_idempotency_runs_side_effect_once_across_replay_and_mismatch() {
        let pool = SqlitePool::open_in_memory().expect("in-memory sqlite");
        pool.migrate(&migrations()).expect("migrate");

        let store = SqliteIdempotencyStore::new();
        let key = IdempotencyKey::parse_printable_128("idem-tx-1").expect("valid key");
        let cmd_a = CreateItemCommand {
            id: ItemId::parse("ord-1").expect("id"),
            title: "Original".to_owned(),
        };
        let cmd_b = CreateItemCommand {
            id: ItemId::parse("ord-2").expect("id"),
            title: "Different".to_owned(),
        };
        let digest_a = compute_payload_sha256_bytes(&cmd_a).expect("digest a");
        let digest_b = compute_payload_sha256_bytes(&cmd_b).expect("digest b");

        let side_effects = AtomicUsize::new(0);

        let first = pool
            .write_tx::<_, ApplicationError, _>(|tx| {
                store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_000),
                    |tx| {
                        side_effects.fetch_add(1, Ordering::AcqRel);
                        let existing = load_item_in_tx(tx, &cmd_a.id)?;
                        let created = decide_create(&cmd_a, existing.as_ref(), 1_000)?;
                        insert_item_in_tx(tx, &created)?;
                        Ok(SqliteIdempotencyReceipt::with_code(201, created))
                    },
                )
            })
            .expect("first execution");
        assert!(first.is_executed());
        assert_eq!(side_effects.load(Ordering::Acquire), 1);

        let replayed = pool
            .write_tx::<_, ApplicationError, _>(|tx| {
                store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(2_000),
                    |tx| {
                        side_effects.fetch_add(1, Ordering::AcqRel);
                        let existing = load_item_in_tx(tx, &cmd_a.id)?;
                        let created = decide_create(&cmd_a, existing.as_ref(), 2_000)?;
                        insert_item_in_tx(tx, &created)?;
                        Ok(SqliteIdempotencyReceipt::with_code(201, created))
                    },
                )
            })
            .expect("replay execution");
        assert!(replayed.is_replayed());
        assert_eq!(replayed.receipt(), first.receipt());
        assert_eq!(side_effects.load(Ordering::Acquire), 1);

        let mismatch = pool
            .write_tx::<_, ApplicationError, _>(|tx| {
                store.execute(
                    tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_b,
                    EpochMs::from_millis(3_000),
                    |tx| {
                        side_effects.fetch_add(1, Ordering::AcqRel);
                        let existing = load_item_in_tx(tx, &cmd_b.id)?;
                        let created = decide_create(&cmd_b, existing.as_ref(), 3_000)?;
                        insert_item_in_tx(tx, &created)?;
                        Ok(SqliteIdempotencyReceipt::with_code(201, created))
                    },
                )
            })
            .expect("mismatch outcome");
        assert_eq!(mismatch, IdempotentExecution::Mismatch);
        assert_eq!(side_effects.load(Ordering::Acquire), 1);

        assert_eq!(
            status_code(&IdempotencyMismatchPolicy::Rejected422.to_application_error()),
            422
        );
        assert_eq!(
            status_code(&IdempotencyMismatchPolicy::Conflict409.to_application_error()),
            409
        );
    }
}

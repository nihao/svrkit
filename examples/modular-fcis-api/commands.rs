//! Thin imperative command shell: atomic SQLite idempotency + `If-Match` optimistic locking.
//!
//! All database work executes synchronously inside `SqlitePool::write_tx_async` so write locks
//! are never held across `.await` points.

use axum::extract::State;
use axum::http::StatusCode;
use svrkit::db_sqlite::rusqlite::{OptionalExtension as _, Transaction, params};
use svrkit::db_sqlite::{
    IdempotentResponse, SqliteError, SqliteIdempotencySpec, execute_idempotent,
};
use svrkit::http::request::Path;
use svrkit::prelude::*;

use crate::AppState;
use crate::model::{
    CreateItemCommand, CreateItemRequest, Item, ItemId, RenameItemCommand, RenameItemRequest,
    decide_create, decide_rename,
};

const IDEMPOTENCY_SCOPE: &str = "GLOBAL";
const CREATE_ENDPOINT: &str = "POST /v1/items";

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
    let parsed_id =
        ItemId::parse(&raw_id).map_err(|err| CorruptFact::new("items", "id", err.to_string()))?;
    let version = u64::try_from(raw_version)
        .map_err(|_| CorruptFact::new("items", "version", "negative version"))?;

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
    let digest = svrkit::compute_payload_sha256(&cmd)
        .map_err(|err| ApiError::new(ApplicationError::internal_with_source(err)))?;
    let now_ms = state.clock.now_millis();

    let (item, status, replayed) = state
        .pool
        .write_tx_async(move |tx| {
            if let Some(key) = idem_key {
                let spec = SqliteIdempotencySpec::new(
                    IDEMPOTENCY_SCOPE,
                    &key,
                    CREATE_ENDPOINT,
                    &digest,
                    now_ms,
                );
                let exec = execute_idempotent(tx, &spec, |tx| {
                    let existing = load_item_in_tx(tx, &cmd.id)?;
                    let created = decide_create(&cmd, existing.as_ref(), now_ms)?;
                    insert_item_in_tx(tx, &created)?;
                    Ok(IdempotentResponse::created(created))
                })?;
                let status = StatusCode::from_u16(exec.status_code).unwrap_or(StatusCode::CREATED);
                Ok::<_, ApplicationError>((exec.response, status, exec.replayed))
            } else {
                let existing = load_item_in_tx(tx, &cmd.id)?;
                let created = decide_create(&cmd, existing.as_ref(), now_ms)?;
                insert_item_in_tx(tx, &created)?;
                Ok((created, StatusCode::CREATED, false))
            }
        })
        .await
        .map_err(ApiError::new)?;

    let location = format!("/v1/items/{}", item.id);
    let etag = svrkit::http::protocol::format_version_etag(item.version);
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

//! Read-only query slice over unified `svrkit::db`: single-item lookup via `Path<ItemId>` and
//! zero-boilerplate bounded keyset pagination via `CursorQuery<ItemCursor, 20, 50>`.

use axum::Json;
use axum::extract::State;
use svrkit::axum::request::{CursorQuery, Path};
use svrkit::axum::response::ReplyWithEtag;
use svrkit::core::CursorPage;
use svrkit::db::DbQuery;
use svrkit::prelude::*;

use crate::AppState;
use crate::commands::decode_item_row;
use crate::model::{Item, ItemCursor, ItemId};

pub type ListItemsResponse = CursorPage<Item, String>;

/// `GET /v1/items/{id}` — reads a single item with its current version `ETag`.
pub async fn get_item(
    State(state): State<AppState>,
    Path(item_id): Path<ItemId>,
) -> Result<ReplyWithEtag<Item>, ApiError> {
    let mut tx = state.db.begin_read().await.into_api()?;
    let row = tx
        .fetch_optional(
            DbQuery::new(
                "SELECT id, title, version, created_at_ms, updated_at_ms FROM items WHERE id = $1",
            )
            .bind(&item_id),
        )
        .await
        .into_api()?;

    let item = row
        .as_ref()
        .map(decode_item_row)
        .transpose()
        .into_api()?
        .ok_or_else(|| {
            ApiError::new(ApplicationError::not_found(
                "ITEM_NOT_FOUND",
                "Item not found",
            ))
        })?;
    let version = item.version;
    Ok(ReplyWithEtag::ok_version(item, version))
}

/// `GET /v1/items?limit=&cursor=` — deterministic keyset cursor pagination.
pub async fn list_items(
    State(state): State<AppState>,
    CursorQuery(page_req): CursorQuery<ItemCursor, 20, 50>,
) -> Result<Json<ListItemsResponse>, ApiError> {
    let (after_ms, after_id) = match page_req.cursor() {
        Some(cursor) => (Some(cursor.created_at_ms), cursor.id.as_str()),
        None => (None, ""),
    };

    let mut tx = state.db.begin_read().await.into_api()?;
    let rows = tx
        .fetch_all(
            DbQuery::new(
                "SELECT id, title, version, created_at_ms, updated_at_ms \
                 FROM items \
                 WHERE ($1 IS NULL OR created_at_ms > $1 OR (created_at_ms = $1 AND id > $2)) \
                 ORDER BY created_at_ms ASC, id ASC \
                 LIMIT $3",
            )
            .bind(after_ms)
            .bind(after_id)
            .bind(page_req.fetch_limit_i64()),
        )
        .await
        .into_api()?;

    let items: Vec<Item> = rows
        .iter()
        .map(decode_item_row)
        .collect::<Result<Vec<_>, _>>()
        .into_api()?;

    let page = page_req
        .paginate_encoded(items, |last| ItemCursor {
            created_at_ms: last.created_at.as_millis(),
            id: last.id.as_str().to_owned(),
        })
        .into_api()?;

    Ok(Json(page))
}

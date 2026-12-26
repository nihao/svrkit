//! Read-only query slice: single-item lookup and bounded Base64URL cursor pagination.

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use svrkit::axum::request::{Path, Query};
use svrkit::axum::response::ReplyWithEtag;
use svrkit::core::pagination::DEFAULT_MAX_CURSOR_BYTES;
use svrkit::core::{
    DataIntegrityError, PageLimit, decode_optional_bounded_json_cursor, encode_json_cursor,
};
use svrkit::prelude::*;
use svrkit::sqlite::SqliteError;
use svrkit::sqlite::rusqlite::{OptionalExtension as _, params};

use crate::AppState;
use crate::model::{Item, ItemCursor, ItemId};

#[derive(Debug, Deserialize)]
pub struct ListItemsQuery {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ListItemsResponse {
    pub items: Vec<Item>,
    pub next_cursor: Option<String>,
}

/// `GET /v1/items/{id}` — reads a single item with its current version `ETag`.
pub async fn get_item(
    State(state): State<AppState>,
    Path(raw_id): Path<String>,
) -> Result<ReplyWithEtag<Item>, ApiError> {
    let item_id = ItemId::parse(&raw_id).map_err(|err| {
        ApiError::new(
            ApplicationError::bad_request("INVALID_ITEM_ID", "Invalid item identifier")
                .with_detail(err.to_string()),
        )
    })?;

    let found = state
        .pool
        .read_async(move |conn| {
            let row = conn
                .query_row(
                    "SELECT id, title, version, created_at_ms, updated_at_ms FROM items WHERE id = ?1",
                    params![item_id.as_str()],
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

            let Some((id, title, raw_version, created_at_ms, updated_at_ms)) = row else {
                return Ok::<_, ApplicationError>(None);
            };
            let parsed_id = ItemId::parse(&id)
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
        })
        .await
        .map_err(ApiError::new)?;

    let item = found.ok_or_else(|| {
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
    Query(params): Query<ListItemsQuery>,
) -> Result<Json<ListItemsResponse>, ApiError> {
    let limit = PageLimit::resolve(params.limit, 20, 50).map_err(|err| {
        ApiError::new(
            ApplicationError::bad_request("INVALID_LIMIT", "Invalid pagination limit")
                .with_detail(err.to_string()),
        )
    })?;
    let after: Option<ItemCursor> =
        decode_optional_bounded_json_cursor(params.cursor.as_deref(), DEFAULT_MAX_CURSOR_BYTES)
            .map_err(|err| {
                ApiError::new(
                    ApplicationError::bad_request("INVALID_CURSOR", "Invalid pagination cursor")
                        .with_detail(err.to_string()),
                )
            })?;
    let fetch_limit = i64::try_from(limit.fetch_limit()).unwrap_or(51);

    let rows = state
        .pool
        .read_async(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT id, title, version, created_at_ms, updated_at_ms
                     FROM items
                     WHERE (?1 IS NULL OR created_at_ms > ?1 OR (created_at_ms = ?1 AND id > ?2))
                     ORDER BY created_at_ms ASC, id ASC
                     LIMIT ?3",
                )
                .map_err(|err| ApplicationError::from(SqliteError::from(err)))?;

            let (after_ms, after_id) = match &after {
                Some(cursor) => (Some(cursor.created_at_ms), cursor.id.as_str()),
                None => (None, ""),
            };

            let mapped = stmt
                .query_map(params![after_ms, after_id, fetch_limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|err| ApplicationError::from(SqliteError::from(err)))?;

            let mut out = Vec::new();
            for row in mapped {
                let (id, title, raw_version, created_at_ms, updated_at_ms) =
                    row.map_err(|err| ApplicationError::from(SqliteError::from(err)))?;
                let parsed_id = ItemId::parse(&id)
                    .map_err(|err| DataIntegrityError::new("items", "id", err.to_string()))?;
                let version = u64::try_from(raw_version)
                    .map_err(|_| DataIntegrityError::new("items", "version", "negative version"))?;
                out.push(Item {
                    id: parsed_id,
                    title,
                    version,
                    created_at_ms,
                    updated_at_ms,
                });
            }
            Ok::<_, ApplicationError>(out)
        })
        .await
        .map_err(ApiError::new)?;

    let page = limit.paginate(rows, |item| ItemCursor {
        created_at_ms: item.created_at_ms,
        id: item.id.as_str().to_owned(),
    });
    let next_cursor = match page.next_cursor {
        Some(cursor) => Some(
            encode_json_cursor(&cursor)
                .map_err(|err| ApiError::new(ApplicationError::internal_with_source(err)))?,
        ),
        None => None,
    };

    Ok(Json(ListItemsResponse {
        items: page.items,
        next_cursor,
    }))
}

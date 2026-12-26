//! Thin imperative command shell over unified `svrkit::db` (`sqlx 0.8`, portable across SQLite
//! and PostgreSQL): atomic idempotency via `DbIdempotencyStore::execute_optional`, route-scoped
//! `IdempotencyMismatchPolicy` via `ReplyWithEtag::from_idempotent_auto`, and `If-Match`
//! optimistic locking.

use axum::extract::State;
use axum::http::StatusCode;
use svrkit::axum::request::{IfMatchVersion, OptionalIdempotencyKey, ParsedJson, Path};
use svrkit::axum::response::ReplyWithEtag;
use svrkit::core::{
    Clock as _, DataIntegrityError, EpochMs, IdempotencyReceipt, IdempotencyScope,
    compute_payload_sha256_bytes,
};
use svrkit::db::{DbIdempotencyStore, DbQuery, DbRow, DbTx};
use svrkit::http::format_version_etag;
use svrkit::prelude::*;

use crate::AppState;
use crate::model::{
    CreateItemCommand, CreateItemRequest, Item, ItemId, RenameItemCommand, RenameItemRequest,
    decide_create, decide_rename,
};

const CREATE_OPERATION: &str = "POST /v1/items";

pub(crate) fn decode_item_row(row: &DbRow) -> Result<Item, ApplicationError> {
    let id: ItemId = row.try_get_at(0)?;
    let title: String = row.try_get_at(1)?;
    let raw_version: i64 = row.try_get_at(2)?;
    let created_at: EpochMs = row.try_get_at(3)?;
    let updated_at: EpochMs = row.try_get_at(4)?;
    let version = u64::try_from(raw_version)
        .map_err(|_| DataIntegrityError::new("items", "version", "negative version"))?;
    Ok(Item {
        id,
        title,
        version,
        created_at,
        updated_at,
    })
}

async fn load_item_in_tx(tx: &mut DbTx<'_>, id: &ItemId) -> Result<Option<Item>, ApplicationError> {
    let row = tx
        .fetch_optional(
            DbQuery::new(
                "SELECT id, title, version, created_at_ms, updated_at_ms FROM items WHERE id = $1",
            )
            .bind(id),
        )
        .await?;
    row.as_ref().map(decode_item_row).transpose()
}

async fn insert_item_in_tx(tx: &mut DbTx<'_>, item: &Item) -> Result<(), ApplicationError> {
    let version = i64::try_from(item.version)
        .map_err(|_| ApplicationError::internal("INTERNAL_ERROR", "item version overflow"))?;
    tx.execute(
        DbQuery::new(
            "INSERT INTO items (id, title, version, created_at_ms, updated_at_ms) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&item.id)
        .bind(item.title.as_str())
        .bind(version)
        .bind(item.created_at)
        .bind(item.updated_at),
    )
    .await?;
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
        .map_err(ApplicationError::internal_with_source)
        .into_api()?;
    let now = state.clock.now_ms();

    let mut tx = state.db.begin().await.into_api()?;
    let execution = DbIdempotencyStore::new()
        .execute_optional(
            &mut tx,
            &IdempotencyScope::GLOBAL,
            CREATE_OPERATION,
            idem_key.as_ref(),
            &digest,
            now,
            |tx| {
                Box::pin(async move {
                    let existing = load_item_in_tx(tx, &cmd.id).await?;
                    let created = decide_create(&cmd, existing.as_ref(), now)?;
                    insert_item_in_tx(tx, &created).await?;
                    Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(
                        StatusCode::CREATED.as_u16(),
                        created,
                    ))
                })
            },
        )
        .await
        .into_api()?;
    tx.commit().await.into_api()?;

    ReplyWithEtag::from_idempotent_auto(execution, |receipt| {
        let status = StatusCode::from_u16(receipt.code).unwrap_or(StatusCode::CREATED);
        let item = receipt.payload;
        let location = format!("/v1/items/{}", item.id);
        let etag = format_version_etag(item.version);
        ReplyWithEtag::new(status, item, etag).with_location(location)
    })
}

/// `PATCH /v1/items/{id}` — optimistic-locked rename requiring `If-Match: "v<N>"`.
pub async fn rename_item(
    State(state): State<AppState>,
    Path(item_id): Path<ItemId>,
    IfMatchVersion(expected_version): IfMatchVersion,
    parsed: ParsedJson<RenameItemRequest, RenameItemCommand>,
) -> Result<ReplyWithEtag<Item>, ApiError> {
    let cmd = parsed.into_inner();
    let now = state.clock.now_ms();

    let mut tx = state.db.begin().await.into_api()?;
    let existing = load_item_in_tx(&mut tx, &item_id).await.into_api()?;
    let next = decide_rename(existing.as_ref(), expected_version, &cmd, now).into_api()?;
    let next_v = i64::try_from(next.version)
        .map_err(|_| ApplicationError::internal("INTERNAL_ERROR", "item version overflow"))
        .into_api()?;
    let expected_v = i64::try_from(expected_version)
        .map_err(|_| ApplicationError::internal("INTERNAL_ERROR", "expected version overflow"))
        .into_api()?;

    let res = tx
        .execute(
            DbQuery::new(
                "UPDATE items \
                 SET title = $1, version = $2, updated_at_ms = $3 \
                 WHERE id = $4 AND version = $5",
            )
            .bind(next.title.as_str())
            .bind(next_v)
            .bind(next.updated_at)
            .bind(&next.id)
            .bind(expected_v),
        )
        .await
        .into_api()?;
    if res.rows_affected() != 1 {
        return Err(ApiError::new(ApplicationError::precondition_failed(
            "VERSION_CONFLICT",
            "Item was concurrently modified",
        )));
    }
    tx.commit().await.into_api()?;

    let version = next.version;
    Ok(ReplyWithEtag::ok_version(next, version))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use svrkit::core::IdempotentExecution;
    use svrkit::db::Db;
    use svrkit::http::{IdempotencyMismatchPolicy, status_code};

    use crate::migrations;

    use super::*;

    #[tokio::test]
    async fn db_idempotency_runs_side_effect_once_across_replay_and_mismatch() {
        let db = Db::open_in_memory().await.expect("in-memory sqlite");
        db.migrate(&migrations()).await.expect("migrate");

        let store = DbIdempotencyStore::new();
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

        let first = {
            let mut tx = db.begin().await.expect("begin");
            let out = store
                .execute(
                    &mut tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(1_000),
                    |tx| {
                        let cmd = cmd_a.clone();
                        let side_effects = &side_effects;
                        Box::pin(async move {
                            side_effects.fetch_add(1, Ordering::AcqRel);
                            let existing = load_item_in_tx(tx, &cmd.id).await?;
                            let created = decide_create(
                                &cmd,
                                existing.as_ref(),
                                EpochMs::from_millis(1_000),
                            )?;
                            insert_item_in_tx(tx, &created).await?;
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
                        })
                    },
                )
                .await
                .expect("first execution");
            tx.commit().await.expect("commit");
            out
        };
        assert!(first.is_executed());
        assert_eq!(side_effects.load(Ordering::Acquire), 1);

        let replayed = {
            let mut tx = db.begin().await.expect("begin");
            let out = store
                .execute(
                    &mut tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_a,
                    EpochMs::from_millis(2_000),
                    |tx| {
                        let cmd = cmd_a.clone();
                        let side_effects = &side_effects;
                        Box::pin(async move {
                            side_effects.fetch_add(1, Ordering::AcqRel);
                            let existing = load_item_in_tx(tx, &cmd.id).await?;
                            let created = decide_create(
                                &cmd,
                                existing.as_ref(),
                                EpochMs::from_millis(2_000),
                            )?;
                            insert_item_in_tx(tx, &created).await?;
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
                        })
                    },
                )
                .await
                .expect("replay execution");
            tx.commit().await.expect("commit");
            out
        };
        assert!(replayed.is_replayed());
        assert_eq!(replayed.receipt(), first.receipt());
        assert_eq!(side_effects.load(Ordering::Acquire), 1);

        let mismatch = {
            let mut tx = db.begin().await.expect("begin");
            store
                .execute(
                    &mut tx,
                    &IdempotencyScope::GLOBAL,
                    CREATE_OPERATION,
                    &key,
                    &digest_b,
                    EpochMs::from_millis(3_000),
                    |tx| {
                        let cmd = cmd_b.clone();
                        let side_effects = &side_effects;
                        Box::pin(async move {
                            side_effects.fetch_add(1, Ordering::AcqRel);
                            let existing = load_item_in_tx(tx, &cmd.id).await?;
                            let created = decide_create(
                                &cmd,
                                existing.as_ref(),
                                EpochMs::from_millis(3_000),
                            )?;
                            insert_item_in_tx(tx, &created).await?;
                            Ok::<_, ApplicationError>(IdempotencyReceipt::with_code(201, created))
                        })
                    },
                )
                .await
                .expect("mismatch outcome")
        };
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
        db.close().await;
    }
}

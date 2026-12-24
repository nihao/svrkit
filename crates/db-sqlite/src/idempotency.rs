//! In-transaction SQLite scoped idempotency helpers delegating replay/conflict/corruption
//! decisions to `svrkit_core::evaluate_idempotency_replay`.
//!
//! The adapter never takes ownership of application schemas. Applications explicitly include
//! [`IDEMPOTENCY_RECORDS_DDL`] (or [`idempotency_records_migration`]) in their own migrations.

use rusqlite::{OptionalExtension as _, Transaction, params};
use serde::{Serialize, de::DeserializeOwned};
use svrkit_core::{
    ApplicationError, IdempotencyKey, IdempotencyMismatchPolicy, IdempotencyOutcome,
    IdempotencyPolicy, StoredIdempotencyRecord, evaluate_idempotency_replay,
};

use crate::error::{SqliteError, corrupt_column};
use crate::pure::Migration;

/// Canonical SQLite table name storing scoped idempotency receipts.
pub const IDEMPOTENCY_RECORDS_TABLE: &str = "idempotency_records";

/// Explicit DDL for the `idempotency_records` receipt table.
///
/// Primary key: `(scope_key, idempotency_key)`.
/// Columns: `endpoint`, `request_hash`, `status_code`, `response_json`, `created_at_ms`.
pub const IDEMPOTENCY_RECORDS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS idempotency_records (
    scope_key TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    response_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (scope_key, idempotency_key)
);";

/// Constructs an explicit [`Migration`] creating the `idempotency_records` receipt table at
/// the caller-chosen `version`.
#[must_use]
pub const fn idempotency_records_migration(version: i64) -> Migration {
    Migration::new(
        version,
        "create_idempotency_records",
        IDEMPOTENCY_RECORDS_DDL,
    )
}

/// Explicitly executes [`IDEMPOTENCY_RECORDS_DDL`] inside `tx`.
pub fn ensure_idempotency_records_table(tx: &Transaction<'_>) -> Result<(), SqliteError> {
    tx.execute_batch(IDEMPOTENCY_RECORDS_DDL)?;
    Ok(())
}

/// Parameters identifying a scoped idempotent operation executed inside a SQLite transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqliteIdempotencySpec<'a> {
    pub scope_key: &'a str,
    pub idempotency_key: &'a IdempotencyKey,
    pub endpoint: &'a str,
    pub request_hash: &'a str,
    pub mismatch_policy: IdempotencyMismatchPolicy,
    pub created_at_ms: i64,
}

impl<'a> SqliteIdempotencySpec<'a> {
    /// Builds a [`SqliteIdempotencySpec`] defaulting to [`IdempotencyMismatchPolicy::Rejected422`].
    #[must_use]
    pub const fn new(
        scope_key: &'a str,
        idempotency_key: &'a IdempotencyKey,
        endpoint: &'a str,
        request_hash: &'a str,
        created_at_ms: i64,
    ) -> Self {
        Self {
            scope_key,
            idempotency_key,
            endpoint,
            request_hash,
            mismatch_policy: IdempotencyMismatchPolicy::Rejected422,
            created_at_ms,
        }
    }

    /// Overrides the mismatch status policy (`422` vs `409`).
    #[must_use]
    pub const fn with_mismatch_policy(mut self, policy: IdempotencyMismatchPolicy) -> Self {
        self.mismatch_policy = policy;
        self
    }

    /// Applies the mismatch rule from a full [`IdempotencyPolicy`].
    #[must_use]
    pub const fn with_policy(mut self, policy: IdempotencyPolicy) -> Self {
        self.mismatch_policy = policy.mismatch;
        self
    }
}

/// Fresh mutation output returned by an idempotent transaction closure before persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentResponse<T> {
    pub status_code: u16,
    pub body: T,
}

impl<T> IdempotentResponse<T> {
    /// Creates an [`IdempotentResponse`] with an explicit HTTP status code (`100..=599`).
    #[must_use]
    pub const fn new(status_code: u16, body: T) -> Self {
        Self { status_code, body }
    }

    /// Convenience constructor for HTTP `200 OK`.
    #[must_use]
    pub const fn ok(body: T) -> Self {
        Self::new(200, body)
    }

    /// Convenience constructor for HTTP `201 Created`.
    #[must_use]
    pub const fn created(body: T) -> Self {
        Self::new(201, body)
    }
}

/// Outcome of [`execute_idempotent`] or [`execute_optional_idempotent`], preserving the original
/// HTTP status code (including `201`) across replays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotentExecution<T> {
    pub status_code: u16,
    pub response: T,
    pub replayed: bool,
}

/// Looks up `(scope_key, idempotency_key)` in `idempotency_records` inside `tx` and delegates
/// replay/conflict/corruption evaluation to [`evaluate_idempotency_replay`].
///
/// - Missing row -> `Ok(IdempotencyOutcome::Fresh)`
/// - Exact `(endpoint, request_hash)` match -> `Ok(IdempotencyOutcome::Replay { status_code, response })`
/// - Mismatched `endpoint` or `request_hash` -> `Err(ApplicationError)` (`422` or `409`, `IDEMPOTENCY_KEY_REUSED`)
/// - Corrupt column types, invalid status code, blank metadata, or broken JSON -> `Err(ApplicationError)` wrapping [`svrkit_core::CorruptFact`] (`500`)
pub fn lookup_idempotency_record<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
) -> Result<IdempotencyOutcome<T>, ApplicationError> {
    let mut stmt = tx
        .prepare_cached(
            "SELECT endpoint, request_hash, status_code, response_json \
             FROM idempotency_records \
             WHERE scope_key = ?1 AND idempotency_key = ?2",
        )
        .map_err(SqliteError::from)?;

    let mut rows = stmt
        .query(params![spec.scope_key, spec.idempotency_key.as_str()])
        .map_err(SqliteError::from)?;

    let Some(row) = rows.next().map_err(SqliteError::from)? else {
        return evaluate_idempotency_replay(
            spec.endpoint,
            spec.request_hash,
            None,
            spec.mismatch_policy,
        );
    };

    let stored_endpoint: String = row
        .get(0)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "endpoint", err))?;
    let stored_hash: String = row
        .get(1)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "request_hash", err))?;
    let stored_status: i64 = row
        .get(2)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "status_code", err))?;
    let stored_json: String = row
        .get(3)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "response_json", err))?;

    let record = StoredIdempotencyRecord {
        operation: &stored_endpoint,
        request_digest: &stored_hash,
        status_code: stored_status,
        response_json: &stored_json,
    };

    evaluate_idempotency_replay(
        spec.endpoint,
        spec.request_hash,
        Some(record),
        spec.mismatch_policy,
    )
}

/// Persists a fresh idempotency receipt row inside `tx`.
pub fn store_idempotency_record<T: Serialize>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
    status_code: u16,
    response: &T,
) -> Result<(), ApplicationError> {
    if !(100..=599).contains(&status_code) {
        return Err(ApplicationError::internal(
            "INVALID_IDEMPOTENCY_STATUS",
            "Invalid HTTP status code for idempotency record",
        ));
    }
    let response_json = serde_json::to_string(response).map_err(|err| {
        ApplicationError::internal(
            "IDEMPOTENCY_SERIALIZE_FAILED",
            "Failed to serialize response",
        )
        .with_source(err)
    })?;

    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO idempotency_records \
             (scope_key, idempotency_key, endpoint, request_hash, status_code, response_json, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(SqliteError::from)?;

    stmt.execute(params![
        spec.scope_key,
        spec.idempotency_key.as_str(),
        spec.endpoint,
        spec.request_hash,
        i64::from(status_code),
        response_json,
        spec.created_at_ms,
    ])
    .map_err(SqliteError::from)?;

    Ok(())
}

/// Executes a transactional mutation `work` with scoped idempotency inside an active `IMMEDIATE`
/// write transaction `tx`.
///
/// - On cache hit with matching `(endpoint, request_hash)`: skips `work` and replays the stored
///   `status_code` (preserving `201`, etc.) and deserialized `response`.
/// - On cache hit with mismatched parameters: returns `422` or `409` (`IDEMPOTENCY_KEY_REUSED`)
///   without altering the stored record.
/// - On corrupt stored row: returns a `500` [`ApplicationError`] wrapping [`svrkit_core::CorruptFact`].
/// - On fresh key: runs `work(tx)`. If `work` succeeds, stores the receipt in the same transaction;
///   if `work` fails, returns `Err` so the caller's `write_tx` rolls back everything atomically.
pub fn execute_idempotent<T, F>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
    work: F,
) -> Result<IdempotentExecution<T>, ApplicationError>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce(&Transaction<'_>) -> Result<IdempotentResponse<T>, ApplicationError>,
{
    match lookup_idempotency_record::<T>(tx, spec)? {
        IdempotencyOutcome::Replay {
            status_code,
            response,
        } => Ok(IdempotentExecution {
            status_code,
            response,
            replayed: true,
        }),
        IdempotencyOutcome::Fresh => {
            let fresh = work(tx)?;
            store_idempotency_record(tx, spec, fresh.status_code, &fresh.body)?;
            Ok(IdempotentExecution {
                status_code: fresh.status_code,
                response: fresh.body,
                replayed: false,
            })
        }
    }
}

/// Optional-key variant of [`execute_idempotent`].
///
/// When `spec` is `None`, executes `work(tx)` directly without touching `idempotency_records`.
pub fn execute_optional_idempotent<T, F>(
    tx: &Transaction<'_>,
    spec: Option<&SqliteIdempotencySpec<'_>>,
    work: F,
) -> Result<IdempotentExecution<T>, ApplicationError>
where
    T: Serialize + DeserializeOwned,
    F: FnOnce(&Transaction<'_>) -> Result<IdempotentResponse<T>, ApplicationError>,
{
    match spec {
        Some(spec) => execute_idempotent(tx, spec, work),
        None => {
            let fresh = work(tx)?;
            Ok(IdempotentExecution {
                status_code: fresh.status_code,
                response: fresh.body,
                replayed: false,
            })
        }
    }
}

/// Checks whether a raw `(scope_key, idempotency_key)` record currently exists inside `tx`.
pub fn idempotency_record_exists(
    tx: &Transaction<'_>,
    scope_key: &str,
    idempotency_key: &IdempotencyKey,
) -> Result<bool, SqliteError> {
    let found: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM idempotency_records WHERE scope_key = ?1 AND idempotency_key = ?2",
            params![scope_key, idempotency_key.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    Ok(found.is_some())
}

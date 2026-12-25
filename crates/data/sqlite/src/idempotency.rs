//! In-transaction SQLite scoped idempotency helpers delegating replay/mismatch/corruption
//! decisions to `svrkit_core::evaluate_idempotency_replay`.
//!
//! The adapter is protocol-agnostic and never takes ownership of application schemas. Applications
//! explicitly include [`IDEMPOTENCY_RECORDS_DDL`] (or [`idempotency_records_migration`]) in their
//! own migrations.

use rusqlite::{OptionalExtension as _, Transaction, params};
use serde::{Serialize, de::DeserializeOwned};
use svrkit_core::{
    DataIntegrityError, IdempotencyKey, IdempotencyOutcome, StoredIdempotencyRecord,
    evaluate_idempotency_replay,
};

use crate::error::{SqliteError, corrupt_column};
use crate::pure::Migration;

/// Canonical SQLite table name storing scoped idempotency receipts.
pub const IDEMPOTENCY_RECORDS_TABLE: &str = "idempotency_records";

/// Default receipt code stored in the legacy `status_code` column when callers do not specify
/// an explicit receipt code (`200`).
pub const DEFAULT_RECEIPT_CODE: u16 = 200;

/// Minimum permitted persisted receipt code for the legacy `status_code` storage column (`100`).
pub const MIN_RECEIPT_CODE: u16 = 100;

/// Maximum permitted persisted receipt code for the legacy `status_code` storage column (`599`).
pub const MAX_RECEIPT_CODE: u16 = 599;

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
    pub operation: &'a str,
    pub request_digest: &'a str,
    pub created_at_ms: i64,
}

impl<'a> SqliteIdempotencySpec<'a> {
    /// Builds a protocol-agnostic [`SqliteIdempotencySpec`].
    #[must_use]
    pub const fn new(
        scope_key: &'a str,
        idempotency_key: &'a IdempotencyKey,
        operation: &'a str,
        request_digest: &'a str,
        created_at_ms: i64,
    ) -> Self {
        Self {
            scope_key,
            idempotency_key,
            operation,
            request_digest,
            created_at_ms,
        }
    }
}

/// Persisted idempotency receipt carrying a serialized payload and an opaque storage-constrained
/// receipt code (`100..=599`).
///
/// The `code` field maps directly to the legacy `status_code` column in `idempotency_records` so
/// existing rows and caller-supplied codes round-trip verbatim without dictating caller protocol
/// semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyReceipt<T> {
    pub code: u16,
    pub payload: T,
}

impl<T> IdempotencyReceipt<T> {
    /// Creates a receipt with [`DEFAULT_RECEIPT_CODE`] (`200`).
    #[must_use]
    pub const fn new(payload: T) -> Self {
        Self {
            code: DEFAULT_RECEIPT_CODE,
            payload,
        }
    }

    /// Creates a receipt with an explicit storage-constrained receipt `code` (`100..=599`).
    #[must_use]
    pub const fn with_code(code: u16, payload: T) -> Self {
        Self { code, payload }
    }
}

/// Protocol-agnostic outcome of [`execute_idempotent`] or [`execute_optional_idempotent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentExecution<T> {
    /// Fresh mutation ran and its receipt was persisted in the active transaction.
    Executed(IdempotencyReceipt<T>),
    /// Stored receipt matched `(operation, request_digest)`; callback was not executed.
    Replayed(IdempotencyReceipt<T>),
    /// Stored receipt bound the key to a different operation or request digest; callback was not
    /// executed and the stored record was left untouched.
    Mismatch,
}

impl<T> IdempotentExecution<T> {
    #[must_use]
    pub const fn is_executed(&self) -> bool {
        matches!(self, Self::Executed(_))
    }

    #[must_use]
    pub const fn is_replayed(&self) -> bool {
        matches!(self, Self::Replayed(_))
    }

    #[must_use]
    pub const fn is_mismatch(&self) -> bool {
        matches!(self, Self::Mismatch)
    }

    #[must_use]
    pub const fn receipt(&self) -> Option<&IdempotencyReceipt<T>> {
        match self {
            Self::Executed(receipt) | Self::Replayed(receipt) => Some(receipt),
            Self::Mismatch => None,
        }
    }

    #[must_use]
    pub fn into_receipt(self) -> Option<IdempotencyReceipt<T>> {
        match self {
            Self::Executed(receipt) | Self::Replayed(receipt) => Some(receipt),
            Self::Mismatch => None,
        }
    }
}

fn validate_stored_receipt_code(raw: i64) -> Result<u16, DataIntegrityError> {
    if !(i64::from(MIN_RECEIPT_CODE)..=i64::from(MAX_RECEIPT_CODE)).contains(&raw) {
        return Err(DataIntegrityError::new(
            IDEMPOTENCY_RECORDS_TABLE,
            "status_code",
            format!(
                "stored receipt code {raw} is outside storage bounds {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
            ),
        ));
    }
    u16::try_from(raw).map_err(|_| {
        DataIntegrityError::new(
            IDEMPOTENCY_RECORDS_TABLE,
            "status_code",
            format!("stored receipt code {raw} cannot convert to u16"),
        )
    })
}

/// Looks up `(scope_key, idempotency_key)` in `idempotency_records` inside `tx` and delegates
/// replay/mismatch/corruption evaluation to [`evaluate_idempotency_replay`].
///
/// - Missing row -> `Ok(IdempotencyOutcome::New)`
/// - Exact `(operation, request_digest)` match -> `Ok(IdempotencyOutcome::Replay(receipt))`
/// - Mismatched `operation` or `request_digest` -> `Ok(IdempotencyOutcome::Mismatch)`
/// - Corrupt column types, out-of-range `status_code`, blank metadata, or broken JSON ->
///   `Err(SqliteError::DataIntegrityError(_))`
pub fn lookup_idempotency_record<T: DeserializeOwned>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
) -> Result<IdempotencyOutcome<IdempotencyReceipt<T>>, SqliteError> {
    let mut stmt = tx.prepare_cached(
        "SELECT endpoint, request_hash, status_code, response_json \
         FROM idempotency_records \
         WHERE scope_key = ?1 AND idempotency_key = ?2",
    )?;

    let mut rows = stmt.query(params![spec.scope_key, spec.idempotency_key.as_str()])?;

    let Some(row) = rows.next()? else {
        return Ok(IdempotencyOutcome::New);
    };

    let stored_operation: String = row
        .get(0)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "endpoint", err))?;
    let stored_digest: String = row
        .get(1)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "request_hash", err))?;
    let stored_code_raw: i64 = row
        .get(2)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "status_code", err))?;
    let stored_json: String = row
        .get(3)
        .map_err(|err| corrupt_column(IDEMPOTENCY_RECORDS_TABLE, "response_json", err))?;

    let code = validate_stored_receipt_code(stored_code_raw)?;

    let record = StoredIdempotencyRecord {
        operation: &stored_operation,
        request_digest: &stored_digest,
        payload_json: &stored_json,
    };

    match evaluate_idempotency_replay::<T>(spec.operation, spec.request_digest, Some(record))? {
        IdempotencyOutcome::New => Ok(IdempotencyOutcome::New),
        IdempotencyOutcome::Replay(payload) => Ok(IdempotencyOutcome::Replay(IdempotencyReceipt {
            code,
            payload,
        })),
        IdempotencyOutcome::Mismatch => Ok(IdempotencyOutcome::Mismatch),
    }
}

/// Persists a fresh idempotency receipt row inside `tx`.
pub fn store_idempotency_record<T: Serialize>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
    receipt: &IdempotencyReceipt<T>,
) -> Result<(), SqliteError> {
    if !(MIN_RECEIPT_CODE..=MAX_RECEIPT_CODE).contains(&receipt.code) {
        return Err(SqliteError::InvalidReceiptCode { code: receipt.code });
    }
    if spec.operation.trim().is_empty() {
        return Err(SqliteError::InvalidConfig(
            "idempotency operation must not be blank".to_owned(),
        ));
    }
    if spec.request_digest.trim().is_empty() {
        return Err(SqliteError::InvalidConfig(
            "idempotency request_digest must not be blank".to_owned(),
        ));
    }
    let payload_json =
        serde_json::to_string(&receipt.payload).map_err(SqliteError::ReceiptSerialization)?;

    let mut stmt = tx.prepare_cached(
        "INSERT INTO idempotency_records \
         (scope_key, idempotency_key, endpoint, request_hash, status_code, response_json, created_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;

    stmt.execute(params![
        spec.scope_key,
        spec.idempotency_key.as_str(),
        spec.operation,
        spec.request_digest,
        i64::from(receipt.code),
        payload_json,
        spec.created_at_ms,
    ])?;

    Ok(())
}

/// Executes a transactional mutation `work` with scoped idempotency inside an active `IMMEDIATE`
/// write transaction `tx`.
///
/// - On cache hit with matching `(operation, request_digest)`: skips `work` and returns
///   [`IdempotentExecution::Replayed`] with the stored receipt code and decoded payload.
/// - On cache hit with mismatched parameters: skips `work`, leaves the stored record intact, and
///   returns [`IdempotentExecution::Mismatch`]. Callers decide how to project the mismatch at
///   their protocol boundary.
/// - On corrupt stored row: returns `Err` wrapping [`SqliteError::DataIntegrityError`].
/// - On fresh key: runs `work(tx)`. If `work` succeeds, stores the receipt in the same transaction
///   and returns [`IdempotentExecution::Executed`]; if either `work` or receipt persistence fails,
///   returns `Err` so the enclosing `write_tx` rolls back everything atomically.
pub fn execute_idempotent<T, E, F>(
    tx: &Transaction<'_>,
    spec: &SqliteIdempotencySpec<'_>,
    work: F,
) -> Result<IdempotentExecution<T>, E>
where
    T: Serialize + DeserializeOwned,
    E: From<SqliteError>,
    F: FnOnce(&Transaction<'_>) -> Result<IdempotencyReceipt<T>, E>,
{
    match lookup_idempotency_record::<T>(tx, spec).map_err(E::from)? {
        IdempotencyOutcome::Replay(receipt) => Ok(IdempotentExecution::Replayed(receipt)),
        IdempotencyOutcome::Mismatch => Ok(IdempotentExecution::Mismatch),
        IdempotencyOutcome::New => {
            let receipt = work(tx)?;
            store_idempotency_record(tx, spec, &receipt).map_err(E::from)?;
            Ok(IdempotentExecution::Executed(receipt))
        }
    }
}

/// Optional-key variant of [`execute_idempotent`].
///
/// When `spec` is `None`, executes `work(tx)` directly without touching `idempotency_records`.
pub fn execute_optional_idempotent<T, E, F>(
    tx: &Transaction<'_>,
    spec: Option<&SqliteIdempotencySpec<'_>>,
    work: F,
) -> Result<IdempotentExecution<T>, E>
where
    T: Serialize + DeserializeOwned,
    E: From<SqliteError>,
    F: FnOnce(&Transaction<'_>) -> Result<IdempotencyReceipt<T>, E>,
{
    match spec {
        Some(spec) => execute_idempotent(tx, spec, work),
        None => Ok(IdempotentExecution::Executed(work(tx)?)),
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

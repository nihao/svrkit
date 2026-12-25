//! In-transaction SQLite scoped idempotency helpers delegating replay/mismatch/corruption
//! decisions to `svrkit_core::evaluate_idempotency_replay`.
//!
//! The adapter is protocol-agnostic and never takes ownership of application schemas. Applications
//! explicitly include [`IDEMPOTENCY_RECORDS_DDL`] (or [`idempotency_records_migration`]) in their
//! own migrations.

use rusqlite::{OptionalExtension as _, Transaction, params};
use serde::{Serialize, de::DeserializeOwned};
use svrkit_core::{
    DataIntegrityError, DigestBindingOutcome, EpochMs, IdempotencyKey, IdempotencyOutcome,
    IdempotencyScope, StoredIdempotencyRecord, evaluate_digest_binding,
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

// ---------- Value-Typed Scoped Idempotency Store (Symmetrical with PgIdempotencyStore) ----------

/// Canonical SQLite table name storing scoped binary-digest idempotency receipts.
pub const SCOPED_IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

/// Maximum permitted byte length for `resource_kind` in [`SqliteIdempotencyStore`].
const MAX_RESOURCE_KIND_LEN: usize = 96;

/// Explicit DDL for the protocol-agnostic `idempotency_receipts` table used by
/// [`SqliteIdempotencyStore`].
///
/// Primary key: `(scope_kind, scope_key, resource_kind, idempotency_key)`.
pub const SCOPED_IDEMPOTENCY_RECEIPTS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS idempotency_receipts (
    scope_kind TEXT NOT NULL DEFAULT 'GLOBAL',
    scope_key TEXT NOT NULL DEFAULT '',
    resource_kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    command_digest BLOB NOT NULL CHECK (length(command_digest) = 32),
    receipt_code INTEGER NOT NULL,
    receipt_json TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key)
);";

fn is_valid_resource_kind(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && value.len() <= MAX_RESOURCE_KIND_LEN
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_scoped_receipt_code(raw: i64) -> Result<u16, DataIntegrityError> {
    if !(i64::from(MIN_RECEIPT_CODE)..=i64::from(MAX_RECEIPT_CODE)).contains(&raw) {
        return Err(DataIntegrityError::new(
            SCOPED_IDEMPOTENCY_RECEIPTS_TABLE,
            "receipt_code",
            format!(
                "stored receipt code {raw} is outside storage bounds {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
            ),
        ));
    }
    u16::try_from(raw).map_err(|_| {
        DataIntegrityError::new(
            SCOPED_IDEMPOTENCY_RECEIPTS_TABLE,
            "receipt_code",
            format!("stored receipt code {raw} cannot convert to u16"),
        )
    })
}

/// Value-typed SQLite scoped idempotency store symmetrical with `PgIdempotencyStore`.
///
/// Operates on `(&IdempotencyScope, resource_kind, &IdempotencyKey, &[u8; 32], EpochMs)`,
/// delegates digest/kind binding verification to [`evaluate_digest_binding`], and returns
/// non-error [`IdempotencyOutcome`] values (`New` / `Replay` / `Mismatch`) while failing closed
/// with [`SqliteError::DataIntegrityError`] on corrupt rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SqliteIdempotencyStore;

impl SqliteIdempotencyStore {
    /// Creates a [`SqliteIdempotencyStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating `idempotency_receipts`.
    #[must_use]
    pub const fn create_table_ddl(&self) -> &'static str {
        SCOPED_IDEMPOTENCY_RECEIPTS_DDL
    }

    /// Constructs an explicit [`Migration`] creating `idempotency_receipts` at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(
            version,
            "create_idempotency_receipts",
            SCOPED_IDEMPOTENCY_RECEIPTS_DDL,
        )
    }

    /// Explicitly executes [`SCOPED_IDEMPOTENCY_RECEIPTS_DDL`] inside `tx`.
    pub fn ensure_table(&self, tx: &Transaction<'_>) -> Result<(), SqliteError> {
        tx.execute_batch(SCOPED_IDEMPOTENCY_RECEIPTS_DDL)?;
        Ok(())
    }

    /// Evaluates `(scope, resource_kind, idempotency_key, command_digest)` against
    /// `idempotency_receipts` inside `tx`.
    ///
    /// - Missing row -> `Ok(IdempotencyOutcome::New)`
    /// - Matching `(resource_kind, command_digest)` -> `Ok(IdempotencyOutcome::Replay(receipt))`
    /// - Mismatched `command_digest` or `resource_kind` -> `Ok(IdempotencyOutcome::Mismatch)`
    /// - Corrupt blob length, column type, receipt code, or JSON -> `Err(SqliteError::DataIntegrityError(_))`
    pub fn evaluate_replay<T: DeserializeOwned>(
        &self,
        tx: &Transaction<'_>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
    ) -> Result<IdempotencyOutcome<IdempotencyReceipt<T>>, SqliteError> {
        if !is_valid_resource_kind(resource_kind) {
            return Err(SqliteError::InvalidConfig(
                "resource_kind must be 1..=96 non-blank non-control bytes".to_owned(),
            ));
        }

        let mut stmt = tx.prepare_cached(
            "SELECT resource_kind, command_digest, receipt_code, receipt_json \
             FROM idempotency_receipts \
             WHERE scope_kind = ?1 AND scope_key = ?2 AND resource_kind = ?3 AND idempotency_key = ?4",
        )?;

        let mut rows = stmt.query(params![
            scope.scope_kind(),
            scope.scope_key(),
            resource_kind,
            idempotency_key.as_str(),
        ])?;

        let Some(row) = rows.next()? else {
            return Ok(IdempotencyOutcome::New);
        };

        let stored_kind: String = row.get(0).map_err(|err| {
            corrupt_column(SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, "resource_kind", err)
        })?;
        let stored_digest_vec: Vec<u8> = row.get(1).map_err(|err| {
            corrupt_column(SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, "command_digest", err)
        })?;
        let stored_digest: [u8; 32] = stored_digest_vec.try_into().map_err(|_| {
            DataIntegrityError::new(
                SCOPED_IDEMPOTENCY_RECEIPTS_TABLE,
                "command_digest",
                "stored command_digest blob must be exactly 32 bytes",
            )
        })?;
        let stored_code_raw: i64 = row.get(2).map_err(|err| {
            corrupt_column(SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, "receipt_code", err)
        })?;
        let stored_json: String = row.get(3).map_err(|err| {
            corrupt_column(SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, "receipt_json", err)
        })?;

        let code = validate_scoped_receipt_code(stored_code_raw)?;
        match evaluate_digest_binding(resource_kind, command_digest, &stored_kind, &stored_digest)?
        {
            DigestBindingOutcome::Mismatch => Ok(IdempotencyOutcome::Mismatch),
            DigestBindingOutcome::Matched => {
                let payload: T = serde_json::from_str(&stored_json).map_err(|err| {
                    DataIntegrityError::decode(
                        SCOPED_IDEMPOTENCY_RECEIPTS_TABLE,
                        "receipt_json",
                        err,
                    )
                })?;
                Ok(IdempotencyOutcome::Replay(IdempotencyReceipt {
                    code,
                    payload,
                }))
            }
        }
    }

    /// Inserts a fresh scoped receipt into `idempotency_receipts` inside `tx`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit scoped idempotency coordinates without hidden ambient state"
    )]
    pub fn insert<T: Serialize>(
        &self,
        tx: &Transaction<'_>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
        created_at: EpochMs,
        receipt: &IdempotencyReceipt<T>,
    ) -> Result<(), SqliteError> {
        if !(MIN_RECEIPT_CODE..=MAX_RECEIPT_CODE).contains(&receipt.code) {
            return Err(SqliteError::InvalidReceiptCode { code: receipt.code });
        }
        if !is_valid_resource_kind(resource_kind) {
            return Err(SqliteError::InvalidConfig(
                "resource_kind must be 1..=96 non-blank non-control bytes".to_owned(),
            ));
        }
        let receipt_json =
            serde_json::to_string(&receipt.payload).map_err(SqliteError::ReceiptSerialization)?;

        let mut stmt = tx.prepare_cached(
            "INSERT INTO idempotency_receipts \
             (scope_kind, scope_key, resource_kind, idempotency_key, command_digest, receipt_code, receipt_json, created_at_ms) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;

        stmt.execute(params![
            scope.scope_kind(),
            scope.scope_key(),
            resource_kind,
            idempotency_key.as_str(),
            command_digest.as_slice(),
            i64::from(receipt.code),
            receipt_json,
            created_at.as_ms(),
        ])?;
        Ok(())
    }

    /// Executes `work` transactionally with scoped idempotency evaluation and receipt persistence.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit scoped idempotency coordinates without hidden ambient state"
    )]
    pub fn execute<T, E, F>(
        &self,
        tx: &Transaction<'_>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
        created_at: EpochMs,
        work: F,
    ) -> Result<IdempotentExecution<T>, E>
    where
        T: Serialize + DeserializeOwned,
        E: From<SqliteError>,
        F: FnOnce(&Transaction<'_>) -> Result<IdempotencyReceipt<T>, E>,
    {
        match self
            .evaluate_replay::<T>(tx, scope, resource_kind, idempotency_key, command_digest)
            .map_err(E::from)?
        {
            IdempotencyOutcome::Replay(receipt) => Ok(IdempotentExecution::Replayed(receipt)),
            IdempotencyOutcome::Mismatch => Ok(IdempotentExecution::Mismatch),
            IdempotencyOutcome::New => {
                let receipt = work(tx)?;
                self.insert(
                    tx,
                    scope,
                    resource_kind,
                    idempotency_key,
                    command_digest,
                    created_at,
                    &receipt,
                )
                .map_err(E::from)?;
                Ok(IdempotentExecution::Executed(receipt))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};
    use svrkit_core::{ClassifyRetry as _, RetryClass};

    use crate::SqlitePool;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReceiptPayload {
        order_id: i64,
    }

    #[test]
    fn scoped_idempotency_store_replay_mismatch_scope_isolation_and_corrupt_blob() {
        let store = SqliteIdempotencyStore::new();
        let pool = SqlitePool::open_in_memory().expect("in-memory pool");
        pool.migrate(&[store.migration(1)])
            .expect("migrate idempotency_receipts");

        let scope_a = IdempotencyScope::new("TENANT", "acme").expect("scope a");
        let scope_b = IdempotencyScope::new("TENANT", "globex").expect("scope b");
        let key = IdempotencyKey::parse_printable_128("idem-key-1").expect("key");
        let digest_1 = [0x11_u8; 32];
        let digest_2 = [0x22_u8; 32];

        // Fresh key -> New -> Executed.
        let first = pool
            .write_tx::<_, SqliteError, _>(|tx| {
                assert_eq!(
                    store.evaluate_replay::<ReceiptPayload>(
                        tx,
                        &scope_a,
                        "order.create",
                        &key,
                        &digest_1
                    )?,
                    IdempotencyOutcome::New
                );
                store.execute(
                    tx,
                    &scope_a,
                    "order.create",
                    &key,
                    &digest_1,
                    EpochMs(1_000),
                    |_tx| {
                        Ok(IdempotencyReceipt::with_code(
                            201,
                            ReceiptPayload { order_id: 7 },
                        ))
                    },
                )
            })
            .expect("execute fresh");
        assert_eq!(
            first,
            IdempotentExecution::Executed(IdempotencyReceipt::with_code(
                201,
                ReceiptPayload { order_id: 7 }
            ))
        );

        // Same scope/resource/key/digest -> Replay.
        let replayed = pool
            .write_tx::<_, SqliteError, _>(|tx| {
                store.evaluate_replay::<ReceiptPayload>(
                    tx,
                    &scope_a,
                    "order.create",
                    &key,
                    &digest_1,
                )
            })
            .expect("evaluate replay");
        assert_eq!(
            replayed,
            IdempotencyOutcome::Replay(IdempotencyReceipt::with_code(
                201,
                ReceiptPayload { order_id: 7 }
            ))
        );

        // Different digest -> non-error IdempotencyOutcome::Mismatch.
        let mismatch = pool
            .write_tx::<_, SqliteError, _>(|tx| {
                store.evaluate_replay::<ReceiptPayload>(
                    tx,
                    &scope_a,
                    "order.create",
                    &key,
                    &digest_2,
                )
            })
            .expect("evaluate mismatch");
        assert_eq!(mismatch, IdempotencyOutcome::Mismatch);

        // Different scope with same key & resource_kind is isolated -> New.
        let isolated = pool
            .write_tx::<_, SqliteError, _>(|tx| {
                store.evaluate_replay::<ReceiptPayload>(
                    tx,
                    &scope_b,
                    "order.create",
                    &key,
                    &digest_2,
                )
            })
            .expect("evaluate isolated scope");
        assert_eq!(isolated, IdempotencyOutcome::New);

        // Corrupt digest blob length -> DataIntegrityError (Permanent).
        pool.write_tx::<_, SqliteError, _>(|tx| {
            tx.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            tx.execute(
                "UPDATE idempotency_receipts SET command_digest = ?1 WHERE idempotency_key = ?2",
                params![&[0xAA_u8; 16][..], key.as_str()],
            )?;
            tx.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            Ok(())
        })
        .expect("corrupt digest blob");

        let err = pool
            .write_tx::<_, SqliteError, _>(|tx| {
                store.evaluate_replay::<ReceiptPayload>(
                    tx,
                    &scope_a,
                    "order.create",
                    &key,
                    &digest_1,
                )
            })
            .expect_err("corrupt blob must fail closed");
        assert!(matches!(
            err,
            SqliteError::DataIntegrityError(ref fact)
                if fact.entity == SCOPED_IDEMPOTENCY_RECEIPTS_TABLE && fact.field == "command_digest"
        ));
        assert_eq!(err.retry_class(), RetryClass::Permanent);
    }
}

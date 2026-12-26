//! Transactional advisory-lock scoped idempotency receipts for PostgreSQL.
//!
//! Schema contract (primary key `(scope_kind, scope_key, resource_kind, idempotency_key)`):
//! - `scope_kind text NOT NULL DEFAULT 'GLOBAL'`
//! - `scope_key text NOT NULL DEFAULT ''`
//! - `idempotency_key text NOT NULL`
//! - `command_digest bytea NOT NULL CHECK (octet_length(command_digest) = 32)`
//! - `resource_kind text NOT NULL`
//! - `resource_id uuid NOT NULL`
//! - `created_at timestamptz NOT NULL`
//! - `receipt_payload jsonb` (optional)
//!
//! Concurrency & MVCC snapshot discipline:
//! - Operations take `&mut Transaction<'_, Postgres>` so lock acquisition, replay lookup, domain
//!   mutation, and receipt insert execute in a single transaction.
//! - Advisory lock acquisition (`pg_catalog.pg_advisory_xact_lock`) and receipt `SELECT` are ALWAYS
//!   executed as **two separate statements** so PostgreSQL `READ COMMITTED` takes a fresh MVCC
//!   snapshot after waking from lock contention instead of reading a stale pre-wait snapshot.
//! - Multi-key batches acquire locks in a canonical deterministic ascending order to prevent
//!   lock-order inversion deadlocks.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::{PgExecutor, Postgres, Transaction};
use svrkit_core::{
    ApplicationError, DataIntegrityError, DigestBindingOutcome, EpochMicros, ErrorKind,
    IdempotencyOutcome, IdempotencyScope, RetryClass, evaluate_digest_binding,
};
use thiserror::Error;
use uuid::Uuid;

use crate::identifier::QualifiedTable;
use crate::timestamp::PgTimestamp;
use crate::unnest::MAX_PG_BIND_PARAMETERS;

/// Maximum byte length of an idempotency `resource_kind` value (compatible with schema checks).
pub const MAX_RESOURCE_KIND_LEN: usize = 96;

/// Default advisory-lock namespace for idempotency receipts.
pub const DEFAULT_IDEMPOTENCY_LOCK_NAMESPACE: &str = "database.idempotency";

/// Default maximum chunk size for batched `UNNEST` idempotency inserts (`1000 * 8 <= 30_000`).
pub const DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE: usize = 1_000;

/// Validates a non-blank `resource_kind` (`1..=96` bytes, no control characters).
#[must_use]
pub fn is_valid_resource_kind(resource_kind: &str) -> bool {
    !resource_kind.trim().is_empty()
        && resource_kind.len() <= MAX_RESOURCE_KIND_LEN
        && !resource_kind.chars().any(char::is_control)
}

/// Validates an idempotency key for storage (non-blank, `1..=160` bytes, no control chars).
#[must_use]
pub fn is_valid_storage_idempotency_key(key: &str) -> bool {
    !key.trim().is_empty()
        && key.len() <= svrkit_core::idempotency::MAX_SAFE_IDEMPOTENCY_KEY_LEN
        && !key.chars().any(char::is_control)
}

/// Returns the resource-kind component used in advisory lock derivation.
#[must_use]
pub fn advisory_lock_resource_kind<'a>(
    scope: &IdempotencyScope,
    resource_kind: &'a str,
) -> &'a str {
    if scope.is_global() { "" } else { resource_kind }
}

/// Canonical deterministic lock key tuple `(lock_resource_kind, idempotency_key)` for sorting
/// multi-key batches before issuing `pg_advisory_xact_lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalLockKey<'a> {
    pub lock_resource_kind: &'a str,
    pub idempotency_key: &'a str,
}

/// Deduplicates and sorts `(resource_kind, idempotency_key)` pairs into a canonical deterministic
/// lock acquisition order for `scope`.
#[must_use]
pub fn canonical_batch_lock_keys<'a>(
    scope: &IdempotencyScope,
    pairs: &[(&'a str, &'a str)],
) -> Vec<CanonicalLockKey<'a>> {
    let set: BTreeSet<CanonicalLockKey<'a>> = pairs
        .iter()
        .map(|&(resource_kind, idempotency_key)| CanonicalLockKey {
            lock_resource_kind: advisory_lock_resource_kind(scope, resource_kind),
            idempotency_key,
        })
        .collect();
    set.into_iter().collect()
}

const IDEMPOTENCY_ENTITY: &str = "idempotency_receipts";
const IDEMPOTENCY_INSERT_COLS: usize = 8;

type BatchReceiptRow = (String, Vec<u8>, String, Uuid, Option<serde_json::Value>);

const _: () = {
    assert!(IDEMPOTENCY_INSERT_COLS <= MAX_PG_BIND_PARAMETERS);
    assert!(DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE * IDEMPOTENCY_INSERT_COLS <= 30_000);
};

/// Protocol-agnostic errors produced by PostgreSQL idempotency receipt operations.
///
/// Replay digest/kind mismatches are returned as non-error `Ok(IdempotencyOutcome::Mismatch)`
/// rather than an error variant; [`Self::KeyConflict`] signals a unique-constraint (`23505`) write
/// race when inserting without holding the advisory lock.
#[derive(Debug, Error)]
pub enum PgIdempotencyError {
    #[error("invalid idempotency input: {reason}")]
    InvalidInput { reason: &'static str },
    #[error("idempotency key insert collided with an existing row (SQLSTATE 23505)")]
    KeyConflict,
    #[error("duplicate (resource_kind, idempotency_key) entry in batch request")]
    DuplicateBatchKey,
    #[error("corrupt idempotency receipt: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL idempotency database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<PgIdempotencyError> for ApplicationError {
    fn from(err: PgIdempotencyError) -> Self {
        match err {
            PgIdempotencyError::InvalidInput { reason } => {
                Self::bad_request("INVALID_IDEMPOTENCY_INPUT", "Invalid idempotency input")
                    .with_detail(reason)
            }
            PgIdempotencyError::DuplicateBatchKey => Self::bad_request(
                "DUPLICATE_IDEMPOTENCY_BATCH_KEY",
                "Duplicate idempotency key in batch request",
            ),
            PgIdempotencyError::KeyConflict => {
                Self::conflict("IDEMPOTENCY_KEY_CONFLICT", "Idempotency key already exists")
            }
            PgIdempotencyError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgIdempotencyError::Database(raw) => match crate::retry::classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgIdempotencyError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgIdempotencyError::Database(raw))
                }
            },
        }
    }
}

/// Incoming idempotency request to lock and check for replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotencyRequest<'a> {
    pub idempotency_key: &'a str,
    pub command_digest: [u8; 32],
    pub resource_kind: &'a str,
}

/// New receipt to persist within the active transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIdempotencyReceipt<'a> {
    pub request: IdempotencyRequest<'a>,
    pub resource_id: Uuid,
    pub created_at: EpochMicros,
    pub receipt_payload: Option<serde_json::Value>,
}

/// Decoded persisted receipt binding loaded from PostgreSQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgIdempotencyReceipt {
    pub command_digest: [u8; 32],
    pub resource_kind: String,
    pub resource_id: Uuid,
    pub receipt_payload: Option<serde_json::Value>,
}

/// Validated replay match returned when an existing receipt matches `(resource_kind, command_digest)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyReplay {
    pub resource_id: Uuid,
    pub receipt_payload: Option<serde_json::Value>,
}

impl IdempotencyReplay {
    /// Decodes the optional `receipt_payload` JSONB column into `T`, returning [`DataIntegrityError`] if
    /// missing or malformed.
    pub fn decode_payload<T: DeserializeOwned>(self) -> Result<(Uuid, T), PgIdempotencyError> {
        let payload = decode_typed_payload(self.receipt_payload)?;
        Ok((self.resource_id, payload))
    }
}

/// Configured PostgreSQL idempotency receipt store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgIdempotencyStore {
    table: QualifiedTable,
    lock_namespace: String,
    batch_chunk_size: usize,
}

impl PgIdempotencyStore {
    /// Creates a store targeting `table` with default lock namespace `"database.idempotency"` and
    /// batch chunk size `1000`.
    #[must_use]
    pub fn new(table: QualifiedTable) -> Self {
        Self {
            table,
            lock_namespace: DEFAULT_IDEMPOTENCY_LOCK_NAMESPACE.to_owned(),
            batch_chunk_size: DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE,
        }
    }

    /// Creates a store targeting the standard `database.idempotency_receipts` table.
    #[must_use]
    pub fn default_database_table() -> Self {
        // Hardcoded valid lowercase identifiers.
        let table = QualifiedTable::new("database", "idempotency_receipts")
            .unwrap_or_else(|_| unreachable!("static identifiers are valid"));
        Self::new(table)
    }

    #[must_use]
    pub fn with_lock_namespace(mut self, namespace: impl Into<String>) -> Self {
        self.lock_namespace = namespace.into();
        self
    }

    #[must_use]
    pub fn with_batch_chunk_size(mut self, chunk_size: usize) -> Self {
        self.batch_chunk_size = chunk_size.clamp(1, DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE);
        self
    }

    #[must_use]
    pub const fn table(&self) -> &QualifiedTable {
        &self.table
    }

    #[must_use]
    pub fn lock_namespace(&self) -> &str {
        &self.lock_namespace
    }

    /// Returns a schema-compatible `CREATE TABLE IF NOT EXISTS` DDL statement for this store's
    /// qualified table (useful for test setup or bootstrapping).
    #[must_use]
    pub fn schema_ddl(&self) -> String {
        let q = self.table.qualified_name();
        format!(
            "CREATE TABLE IF NOT EXISTS {q} (\
                scope_kind text DEFAULT 'GLOBAL'::text NOT NULL, \
                scope_key text DEFAULT ''::text NOT NULL, \
                idempotency_key text NOT NULL, \
                command_digest bytea NOT NULL, \
                resource_kind text NOT NULL, \
                resource_id uuid NOT NULL, \
                created_at timestamp with time zone NOT NULL, \
                receipt_payload jsonb, \
                CONSTRAINT {tbl}_pkey PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key), \
                CONSTRAINT {tbl}_command_digest_check CHECK (pg_catalog.octet_length(command_digest) = 32), \
                CONSTRAINT {tbl}_resource_kind_check CHECK (pg_catalog.length(pg_catalog.btrim(resource_kind)) >= 1 AND pg_catalog.length(resource_kind) <= {max_rk}), \
                CONSTRAINT {tbl}_scope_kind_check CHECK (pg_catalog.length(pg_catalog.btrim(scope_kind)) >= 1 AND pg_catalog.length(pg_catalog.btrim(scope_kind)) <= 64), \
                CONSTRAINT {tbl}_scope_check CHECK ((scope_kind = 'GLOBAL'::text AND scope_key = ''::text) OR (scope_kind <> 'GLOBAL'::text AND pg_catalog.length(pg_catalog.btrim(scope_key)) >= 1 AND pg_catalog.length(pg_catalog.btrim(scope_key)) <= 160)) \
            )",
            tbl = self.table.table(),
            max_rk = MAX_RESOURCE_KIND_LEN,
        )
    }

    /// Acquires a transaction-scoped advisory lock (`pg_catalog.pg_advisory_xact_lock`) for
    /// `(scope, resource_kind, idempotency_key)` within `tx`.
    pub async fn lock(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &str,
    ) -> Result<(), PgIdempotencyError> {
        validate_key_input(idempotency_key)?;
        if !scope.is_global() {
            validate_resource_kind_input(resource_kind)?;
        }
        let lock_kind = advisory_lock_resource_kind(scope, resource_kind);
        sqlx::query(
            "SELECT pg_catalog.pg_advisory_xact_lock(\
                pg_catalog.hashtextextended(\
                    $1 || pg_catalog.chr(31) || $2 || pg_catalog.chr(31) || $3 \
                    || pg_catalog.chr(31) || $4 || pg_catalog.chr(31) || $5, \
                    2\
                )\
            )",
        )
        .bind(&self.lock_namespace)
        .bind(scope.scope_kind())
        .bind(scope.scope_key())
        .bind(lock_kind)
        .bind(idempotency_key)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Loads an existing receipt row inside `tx` without acquiring an advisory lock.
    pub async fn load_binding(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &str,
    ) -> Result<Option<PgIdempotencyReceipt>, PgIdempotencyError> {
        validate_resource_kind_input(resource_kind)?;
        validate_key_input(idempotency_key)?;
        self.fetch_receipt(&mut **tx, scope, resource_kind, idempotency_key)
            .await
    }

    /// Evaluates an existing receipt inside `tx` without acquiring an advisory lock, returning
    /// [`IdempotencyOutcome::New`], [`IdempotencyOutcome::Replay`], or
    /// [`IdempotencyOutcome::Mismatch`] without treating digest/kind mismatch as an error.
    pub async fn evaluate_replay(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        req: &IdempotencyRequest<'_>,
    ) -> Result<IdempotencyOutcome<IdempotencyReplay>, PgIdempotencyError> {
        validate_request_input(req)?;
        let Some(receipt) = self
            .fetch_receipt(&mut **tx, scope, req.resource_kind, req.idempotency_key)
            .await?
        else {
            return Ok(IdempotencyOutcome::New);
        };
        evaluate_receipt_outcome(receipt, req.command_digest, req.resource_kind)
    }

    /// Acquires the transaction-scoped advisory lock and then evaluates any committed receipt in a
    /// **separate SQL statement** so PostgreSQL `READ COMMITTED` always observes a fresh snapshot
    /// after waiting on a concurrent writer, returning a non-error [`IdempotencyOutcome`].
    pub async fn lock_and_evaluate(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        req: &IdempotencyRequest<'_>,
    ) -> Result<IdempotencyOutcome<IdempotencyReplay>, PgIdempotencyError> {
        validate_request_input(req)?;
        // Statement 1: acquire xact advisory lock.
        self.lock(tx, scope, req.resource_kind, req.idempotency_key)
            .await?;
        // Statement 2: separate SELECT ensures a fresh READ COMMITTED MVCC snapshot.
        self.evaluate_replay(tx, scope, req).await
    }

    /// Convenience wrapper around [`Self::lock_and_evaluate`] decoding a required JSONB payload
    /// `T`, preserving [`IdempotencyOutcome::New`] and [`IdempotencyOutcome::Mismatch`] as
    /// non-error outcomes.
    pub async fn lock_and_replay_payload<T: DeserializeOwned>(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        req: &IdempotencyRequest<'_>,
    ) -> Result<IdempotencyOutcome<(Uuid, T)>, PgIdempotencyError> {
        match self.lock_and_evaluate(tx, scope, req).await? {
            IdempotencyOutcome::New => Ok(IdempotencyOutcome::New),
            IdempotencyOutcome::Mismatch => Ok(IdempotencyOutcome::Mismatch),
            IdempotencyOutcome::Replay(replay) => {
                replay.decode_payload().map(IdempotencyOutcome::Replay)
            }
        }
    }

    /// Inserts a single idempotency receipt within `tx`.
    ///
    /// Maps unique constraint violation (`23505`) to [`PgIdempotencyError::KeyConflict`].
    pub async fn insert(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        receipt: &NewIdempotencyReceipt<'_>,
    ) -> Result<(), PgIdempotencyError> {
        validate_new_receipt(receipt)?;
        let q = self.table.qualified_name();
        let sql = format!(
            "INSERT INTO {q} \
             (scope_kind, scope_key, idempotency_key, command_digest, resource_kind, resource_id, created_at, receipt_payload) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        );
        let rows = sqlx::query(&sql)
            .bind(scope.scope_kind())
            .bind(scope.scope_key())
            .bind(receipt.request.idempotency_key)
            .bind(receipt.request.command_digest.as_slice())
            .bind(receipt.request.resource_kind)
            .bind(receipt.resource_id)
            .bind(PgTimestamp::new(receipt.created_at))
            .bind(&receipt.receipt_payload)
            .execute(&mut **tx)
            .await
            .map_err(map_insert_error)?
            .rows_affected();
        if rows != 1 {
            return Err(PgIdempotencyError::Corrupt(DataIntegrityError::row_count(
                IDEMPOTENCY_ENTITY,
                1,
                rows,
            )));
        }
        Ok(())
    }

    /// Serializes `payload` to JSONB and inserts a single idempotency receipt within `tx`.
    pub async fn insert_with_payload<T: Serialize>(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        req: &IdempotencyRequest<'_>,
        resource_id: Uuid,
        created_at: EpochMicros,
        payload: &T,
    ) -> Result<(), PgIdempotencyError> {
        let value = serde_json::to_value(payload).map_err(|err| {
            PgIdempotencyError::Corrupt(DataIntegrityError::with_source(
                IDEMPOTENCY_ENTITY,
                "receipt_payload",
                "receipt payload serialization failed",
                err,
            ))
        })?;
        self.insert(
            tx,
            scope,
            &NewIdempotencyReceipt {
                request: *req,
                resource_id,
                created_at,
                receipt_payload: Some(value),
            },
        )
        .await
    }

    /// Acquires transaction-scoped advisory locks for a batch of `(resource_kind, idempotency_key)`
    /// pairs in a canonical, deadlock-free ascending lock ID order.
    pub async fn lock_batch(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        pairs: &[(&str, &str)],
    ) -> Result<(), PgIdempotencyError> {
        if pairs.is_empty() {
            return Ok(());
        }
        for &(kind, key) in pairs {
            validate_resource_kind_input(kind)?;
            validate_key_input(key)?;
        }

        let ordered = canonical_batch_lock_keys(scope, pairs);
        if ordered.len() > crate::DEFAULT_UNNEST_MAX_ROWS {
            return Err(PgIdempotencyError::InvalidInput {
                reason: "batch lock count exceeds DEFAULT_UNNEST_MAX_ROWS",
            });
        }
        let lock_kinds: Vec<&str> = ordered.iter().map(|k| k.lock_resource_kind).collect();
        let lock_keys: Vec<&str> = ordered.iter().map(|k| k.idempotency_key).collect();

        let _ = crate::assert_unnest_bounds!(
            max_rows: crate::DEFAULT_UNNEST_MAX_ROWS,
            extra_params: 3;
            &lock_kinds,
            &lock_keys
        );

        // Materialize ALL distinct hash IDs across the entire batch sorted strictly ascending
        // before calling pg_advisory_xact_lock so overlapping batches in any caller order cannot
        // deadlock (never chunked across lock_id order).
        let _locked_count: i64 = sqlx::query_scalar(
            "WITH ordered AS MATERIALIZED ( \
                 SELECT DISTINCT pg_catalog.hashtextextended( \
                     $1 || pg_catalog.chr(31) || $2 || pg_catalog.chr(31) || $3 \
                     || pg_catalog.chr(31) || pairs.lock_kind || pg_catalog.chr(31) || pairs.wanted_key, \
                     2 \
                 ) AS lock_id \
                 FROM ROWS FROM ( \
                     pg_catalog.unnest($4::text[]), \
                     pg_catalog.unnest($5::text[]) \
                 ) AS pairs(lock_kind, wanted_key) \
                 ORDER BY lock_id ASC \
             ) \
             SELECT pg_catalog.count(pg_catalog.pg_advisory_xact_lock(ordered.lock_id)) \
             FROM ordered",
        )
        .bind(&self.lock_namespace)
        .bind(scope.scope_kind())
        .bind(scope.scope_key())
        .bind(&lock_kinds)
        .bind(&lock_keys)
        .fetch_one(&mut **tx)
        .await?;

        Ok(())
    }

    /// Acquires deterministic advisory locks for all batch requests (Statement 1) and then queries
    /// existing receipts in a **separate statement** (Statement 2) so `READ COMMITTED` observes a
    /// fresh MVCC snapshot after any lock wait.
    ///
    /// Returns non-error [`IdempotencyOutcome`] entries aligned 1-to-1 with `requests` order.
    pub async fn lock_and_replay_batch(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        requests: &[IdempotencyRequest<'_>],
    ) -> Result<Vec<IdempotencyOutcome<IdempotencyReplay>>, PgIdempotencyError> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }
        if requests.len() > crate::DEFAULT_UNNEST_MAX_ROWS {
            return Err(PgIdempotencyError::InvalidInput {
                reason: "batch request count exceeds DEFAULT_UNNEST_MAX_ROWS",
            });
        }
        let mut seen = BTreeSet::new();
        for req in requests {
            validate_request_input(req)?;
            if !seen.insert((req.resource_kind, req.idempotency_key)) {
                return Err(PgIdempotencyError::DuplicateBatchKey);
            }
        }

        // Statement 1: acquire all distinct advisory locks in deterministic ascending order.
        let lock_pairs: Vec<(&str, &str)> = requests
            .iter()
            .map(|r| (r.resource_kind, r.idempotency_key))
            .collect();
        self.lock_batch(tx, scope, &lock_pairs).await?;

        // Statement 2: separate SELECT after locks are held so MVCC snapshot is fresh.
        let kinds: Vec<&str> = requests.iter().map(|r| r.resource_kind).collect();
        let keys: Vec<&str> = requests.iter().map(|r| r.idempotency_key).collect();
        let _ = crate::assert_unnest_bounds!(
            max_rows: crate::DEFAULT_UNNEST_MAX_ROWS,
            extra_params: 2;
            &kinds,
            &keys
        );

        let q = self.table.qualified_name();
        let sql = format!(
            "SELECT r.idempotency_key, r.command_digest, r.resource_kind, r.resource_id, r.receipt_payload \
             FROM ROWS FROM ( \
                 pg_catalog.unnest($1::text[]), \
                 pg_catalog.unnest($2::text[]) \
             ) AS wanted(kind, key) \
             JOIN {q} r \
               ON r.scope_kind = $3 \
              AND r.scope_key = $4 \
              AND r.resource_kind = wanted.kind \
              AND r.idempotency_key = wanted.key"
        );

        let raw_rows: Vec<BatchReceiptRow> = sqlx::query_as(&sql)
            .bind(&kinds)
            .bind(&keys)
            .bind(scope.scope_kind())
            .bind(scope.scope_key())
            .fetch_all(&mut **tx)
            .await?;

        let mut by_key = BTreeMap::new();
        for (key, digest, kind, resource_id, payload) in raw_rows {
            if key.trim().is_empty() {
                return Err(PgIdempotencyError::Corrupt(DataIntegrityError::new(
                    IDEMPOTENCY_ENTITY,
                    "idempotency_key",
                    "stored idempotency key is blank",
                )));
            }
            let receipt = decode_receipt_row(digest, kind, resource_id, payload)?;
            by_key.insert((receipt.resource_kind.clone(), key), receipt);
        }

        requests
            .iter()
            .map(|req| {
                match by_key.remove(&(req.resource_kind.to_owned(), req.idempotency_key.to_owned()))
                {
                    Some(receipt) => {
                        evaluate_receipt_outcome(receipt, req.command_digest, req.resource_kind)
                    }
                    None => Ok(IdempotencyOutcome::New),
                }
            })
            .collect()
    }

    /// Inserts a batch of idempotency receipts inside `tx` using chunked `ROWS FROM (pg_catalog.unnest(...))`
    /// statements guarded by [`crate::assert_unnest_bounds!`].
    ///
    /// Receipts are sorted into canonical primary-key order `(resource_kind, idempotency_key)`
    /// before chunking so multi-chunk inserts acquire index/row locks in a deterministic order
    /// across chunks regardless of caller slice ordering.
    pub async fn insert_batch(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        scope: &IdempotencyScope,
        receipts: &[NewIdempotencyReceipt<'_>],
    ) -> Result<(), PgIdempotencyError> {
        if receipts.is_empty() {
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        for receipt in receipts {
            validate_new_receipt(receipt)?;
            if !seen.insert((
                receipt.request.resource_kind,
                receipt.request.idempotency_key,
            )) {
                return Err(PgIdempotencyError::DuplicateBatchKey);
            }
        }

        let mut ordered_receipts: Vec<&NewIdempotencyReceipt<'_>> = receipts.iter().collect();
        ordered_receipts
            .sort_unstable_by_key(|r| (r.request.resource_kind, r.request.idempotency_key));

        let q = self.table.qualified_name();
        let sql = format!(
            "INSERT INTO {q} \
             (scope_kind, scope_key, idempotency_key, command_digest, resource_kind, resource_id, created_at, receipt_payload) \
             SELECT * FROM ROWS FROM ( \
                 pg_catalog.unnest($1::text[]), \
                 pg_catalog.unnest($2::text[]), \
                 pg_catalog.unnest($3::text[]), \
                 pg_catalog.unnest($4::bytea[]), \
                 pg_catalog.unnest($5::text[]), \
                 pg_catalog.unnest($6::uuid[]), \
                 pg_catalog.unnest($7::timestamptz[]), \
                 pg_catalog.unnest($8::jsonb[]) \
             )"
        );

        for chunk in ordered_receipts.chunks(self.batch_chunk_size) {
            let scope_kinds = vec![scope.scope_kind(); chunk.len()];
            let scope_keys = vec![scope.scope_key(); chunk.len()];
            let keys: Vec<&str> = chunk.iter().map(|r| r.request.idempotency_key).collect();
            let digests: Vec<&[u8]> = chunk
                .iter()
                .map(|r| r.request.command_digest.as_slice())
                .collect();
            let kinds: Vec<&str> = chunk.iter().map(|r| r.request.resource_kind).collect();
            let ids: Vec<Uuid> = chunk.iter().map(|r| r.resource_id).collect();
            let timestamps: Vec<PgTimestamp> = chunk
                .iter()
                .map(|r| PgTimestamp::new(r.created_at))
                .collect();
            let payloads: Vec<Option<serde_json::Value>> =
                chunk.iter().map(|r| r.receipt_payload.clone()).collect();

            let expected = crate::assert_unnest_bounds!(
                max_rows: self.batch_chunk_size;
                &scope_kinds,
                &scope_keys,
                &keys,
                &digests,
                &kinds,
                &ids,
                &timestamps,
                &payloads
            ) as u64;

            let rows = sqlx::query(&sql)
                .bind(&scope_kinds)
                .bind(&scope_keys)
                .bind(&keys)
                .bind(&digests)
                .bind(&kinds)
                .bind(&ids)
                .bind(&timestamps)
                .bind(&payloads)
                .execute(&mut **tx)
                .await
                .map_err(map_insert_error)?
                .rows_affected();

            if rows != expected {
                return Err(PgIdempotencyError::Corrupt(DataIntegrityError::row_count(
                    IDEMPOTENCY_ENTITY,
                    expected,
                    rows,
                )));
            }
        }

        Ok(())
    }

    /// Loads decoded JSONB payloads for all receipts matching `(scope_kind, resource_kind, resource_id)`
    /// ordered newest first (`created_at DESC`).
    pub async fn load_payloads_by_resource<'e, E, T>(
        &self,
        executor: E,
        scope_kind: &str,
        resource_kind: &str,
        resource_id: Uuid,
    ) -> Result<Vec<(String, T)>, PgIdempotencyError>
    where
        E: PgExecutor<'e>,
        T: DeserializeOwned,
    {
        validate_resource_kind_input(resource_kind)?;
        let q = self.table.qualified_name();
        let sql = format!(
            "SELECT scope_key, receipt_payload \
             FROM {q} \
             WHERE scope_kind = $1 AND resource_kind = $2 AND resource_id = $3 \
             ORDER BY created_at DESC"
        );
        let rows: Vec<(String, Option<serde_json::Value>)> = sqlx::query_as(&sql)
            .bind(scope_kind)
            .bind(resource_kind)
            .bind(resource_id)
            .fetch_all(executor)
            .await?;

        rows.into_iter()
            .map(|(scope_key, raw)| Ok((scope_key, decode_typed_payload(raw)?)))
            .collect()
    }

    async fn fetch_receipt<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &str,
    ) -> Result<Option<PgIdempotencyReceipt>, PgIdempotencyError> {
        let q = self.table.qualified_name();
        let sql = format!(
            "SELECT command_digest, resource_kind, resource_id, receipt_payload \
             FROM {q} \
             WHERE scope_kind = $1 AND scope_key = $2 AND resource_kind = $3 AND idempotency_key = $4"
        );
        let row: Option<(Vec<u8>, String, Uuid, Option<serde_json::Value>)> = sqlx::query_as(&sql)
            .bind(scope.scope_kind())
            .bind(scope.scope_key())
            .bind(resource_kind)
            .bind(idempotency_key)
            .fetch_optional(executor)
            .await?;
        row.map(|(digest, kind, id, payload)| decode_receipt_row(digest, kind, id, payload))
            .transpose()
    }
}

fn validate_resource_kind_input(resource_kind: &str) -> Result<(), PgIdempotencyError> {
    if is_valid_resource_kind(resource_kind) {
        Ok(())
    } else {
        Err(PgIdempotencyError::InvalidInput {
            reason: "resource_kind must be 1..=96 non-blank non-control bytes",
        })
    }
}

fn validate_key_input(key: &str) -> Result<(), PgIdempotencyError> {
    if is_valid_storage_idempotency_key(key) {
        Ok(())
    } else {
        Err(PgIdempotencyError::InvalidInput {
            reason: "idempotency_key must be 1..=160 non-blank non-control bytes",
        })
    }
}

fn validate_request_input(req: &IdempotencyRequest<'_>) -> Result<(), PgIdempotencyError> {
    validate_resource_kind_input(req.resource_kind)?;
    validate_key_input(req.idempotency_key)
}

fn validate_new_receipt(receipt: &NewIdempotencyReceipt<'_>) -> Result<(), PgIdempotencyError> {
    validate_request_input(&receipt.request)?;
    if receipt.resource_id.is_nil() {
        return Err(PgIdempotencyError::InvalidInput {
            reason: "resource_id must not be nil UUID",
        });
    }
    Ok(())
}

fn map_insert_error(error: sqlx::Error) -> PgIdempotencyError {
    if error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23505") {
        PgIdempotencyError::KeyConflict
    } else {
        PgIdempotencyError::Database(error)
    }
}

pub(crate) fn decode_receipt_row(
    digest: Vec<u8>,
    resource_kind: String,
    resource_id: Uuid,
    receipt_payload: Option<serde_json::Value>,
) -> Result<PgIdempotencyReceipt, PgIdempotencyError> {
    let command_digest: [u8; 32] = digest.try_into().map_err(|_| {
        PgIdempotencyError::Corrupt(DataIntegrityError::new(
            IDEMPOTENCY_ENTITY,
            "command_digest",
            "stored command digest must be 32 bytes",
        ))
    })?;
    if !is_valid_resource_kind(&resource_kind) {
        return Err(PgIdempotencyError::Corrupt(DataIntegrityError::new(
            IDEMPOTENCY_ENTITY,
            "resource_kind",
            "stored resource_kind is blank, exceeds 96 bytes, or contains control characters",
        )));
    }
    if resource_id.is_nil() {
        return Err(PgIdempotencyError::Corrupt(DataIntegrityError::new(
            IDEMPOTENCY_ENTITY,
            "resource_id",
            "stored resource_id must not be nil",
        )));
    }
    Ok(PgIdempotencyReceipt {
        command_digest,
        resource_kind,
        resource_id,
        receipt_payload,
    })
}

pub(crate) fn evaluate_receipt_outcome(
    receipt: PgIdempotencyReceipt,
    expected_digest: [u8; 32],
    expected_resource_kind: &str,
) -> Result<IdempotencyOutcome<IdempotencyReplay>, PgIdempotencyError> {
    match evaluate_digest_binding(
        expected_resource_kind,
        &expected_digest,
        &receipt.resource_kind,
        &receipt.command_digest,
    )? {
        DigestBindingOutcome::Matched => Ok(IdempotencyOutcome::Replay(IdempotencyReplay {
            resource_id: receipt.resource_id,
            receipt_payload: receipt.receipt_payload,
        })),
        DigestBindingOutcome::Mismatch => Ok(IdempotencyOutcome::Mismatch),
    }
}

fn decode_typed_payload<T: DeserializeOwned>(
    raw: Option<serde_json::Value>,
) -> Result<T, PgIdempotencyError> {
    let value = raw.ok_or_else(|| {
        PgIdempotencyError::Corrupt(DataIntegrityError::new(
            IDEMPOTENCY_ENTITY,
            "receipt_payload",
            "missing stored idempotency receipt_payload",
        ))
    })?;
    serde_json::from_value(value).map_err(|err| {
        PgIdempotencyError::Corrupt(DataIntegrityError::decode(
            IDEMPOTENCY_ENTITY,
            "receipt_payload",
            err,
        ))
    })
}

#[cfg(test)]
mod tests {
    use svrkit_core::{ApplicationError, ClassifyRetry as _, ErrorExposure, ErrorKind, RetryClass};

    use super::*;

    #[test]
    fn decode_and_evaluate_receipt_handle_match_mismatch_and_corrupt_facts() {
        let id = Uuid::from_u128(42);
        let dig_a = [0xAA_u8; 32];
        let dig_b = [0xBB_u8; 32];

        let receipt = decode_receipt_row(
            dig_a.to_vec(),
            "ORDER_CREATE".to_owned(),
            id,
            Some(serde_json::json!({"ok": true})),
        )
        .unwrap();

        // Non-error outcome evaluation returns Replay on match and Mismatch on digest/kind mismatch.
        let outcome =
            evaluate_receipt_outcome(receipt.clone(), dig_a, "ORDER_CREATE").expect("match");
        let IdempotencyOutcome::Replay(replay) = outcome else {
            panic!("expected Replay");
        };
        assert_eq!(replay.resource_id, id);
        let (decoded_id, val): (Uuid, serde_json::Value) = replay.decode_payload().unwrap();
        assert_eq!(decoded_id, id);
        assert_eq!(val, serde_json::json!({"ok": true}));

        assert_eq!(
            evaluate_receipt_outcome(receipt.clone(), dig_b, "ORDER_CREATE")
                .expect("digest mismatch"),
            IdempotencyOutcome::Mismatch
        );
        assert_eq!(
            evaluate_receipt_outcome(receipt, dig_a, "OTHER_KIND").expect("kind mismatch"),
            IdempotencyOutcome::Mismatch
        );

        let key_conflict_app: ApplicationError = PgIdempotencyError::KeyConflict.into();
        assert_eq!(key_conflict_app.kind(), ErrorKind::Conflict);
        assert_eq!(
            PgIdempotencyError::KeyConflict.retry_class(),
            RetryClass::Permanent
        );

        // Corrupt stored rows fail closed as DataIntegrityError (Permanent retry class, CorruptFact).
        let bad_cases = [
            decode_receipt_row(vec![0xAA; 31], "ORDER".into(), id, None),
            decode_receipt_row(vec![0xAA; 33], "ORDER".into(), id, None),
            decode_receipt_row(dig_a.to_vec(), "   ".into(), id, None),
            decode_receipt_row(
                dig_a.to_vec(),
                "X".repeat(MAX_RESOURCE_KIND_LEN + 1),
                id,
                None,
            ),
            decode_receipt_row(dig_a.to_vec(), "ORDER".into(), Uuid::nil(), None),
        ];
        for err in bad_cases.into_iter().map(Result::unwrap_err) {
            assert_eq!(err.retry_class(), RetryClass::Permanent);
            let PgIdempotencyError::Corrupt(fact) = err else {
                panic!("expected PgIdempotencyError::Corrupt");
            };
            let app = ApplicationError::from(fact);
            assert!(app.is_corrupt_fact());
            assert_eq!(app.kind(), ErrorKind::Internal);
            assert!(app.is_internal());
            assert_eq!(app.exposure(), ErrorExposure::CorruptFact);
        }

        // Direct corrupt receipt passed to evaluate_receipt_outcome also fails closed via evaluate_digest_binding.
        let blank_receipt = PgIdempotencyReceipt {
            command_digest: dig_a,
            resource_kind: "   ".to_owned(),
            resource_id: id,
            receipt_payload: None,
        };
        assert!(matches!(
            evaluate_receipt_outcome(blank_receipt, dig_a, "ORDER_CREATE"),
            Err(PgIdempotencyError::Corrupt(_))
        ));

        // Missing or invalid typed payload -> DataIntegrityError.
        let missing_payload = IdempotencyReplay {
            resource_id: id,
            receipt_payload: None,
        };
        assert!(matches!(
            missing_payload.decode_payload::<u64>(),
            Err(PgIdempotencyError::Corrupt(_))
        ));

        let wrong_payload = IdempotencyReplay {
            resource_id: id,
            receipt_payload: Some(serde_json::json!("not-a-number")),
        };
        assert!(matches!(
            wrong_payload.decode_payload::<u64>(),
            Err(PgIdempotencyError::Corrupt(_))
        ));
    }

    #[test]
    fn store_ddl_matches_contract() {
        let store = PgIdempotencyStore::default_database_table();
        let ddl = store.schema_ddl();
        assert!(ddl.contains("CREATE TABLE IF NOT EXISTS database.idempotency_receipts"));
        assert!(
            ddl.contains("PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key)")
        );
        assert!(ddl.contains("command_digest bytea NOT NULL"));
        assert!(ddl.contains("resource_id uuid NOT NULL"));
        assert!(ddl.contains("receipt_payload jsonb"));
    }

    #[test]
    fn map_insert_error_maps_unique_violation_to_mismatch_and_preserves_other_errors() {
        use std::borrow::Cow;
        use std::fmt;

        #[derive(Debug)]
        struct FakeDbErr(&'static str);

        impl fmt::Display for FakeDbErr {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for FakeDbErr {}
        impl sqlx::error::DatabaseError for FakeDbErr {
            fn message(&self) -> &str {
                self.0
            }
            fn code(&self) -> Option<Cow<'_, str>> {
                Some(Cow::Borrowed(self.0))
            }
            fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
                self
            }
            fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
                self
            }
            fn kind(&self) -> sqlx::error::ErrorKind {
                sqlx::error::ErrorKind::UniqueViolation
            }
        }

        let unique_err = map_insert_error(sqlx::Error::Database(Box::new(FakeDbErr("23505"))));
        assert!(matches!(unique_err, PgIdempotencyError::KeyConflict));
        assert_eq!(unique_err.retry_class(), RetryClass::Permanent);

        let serial_err = map_insert_error(sqlx::Error::Database(Box::new(FakeDbErr("40001"))));
        assert!(matches!(serial_err, PgIdempotencyError::Database(_)));
        assert_eq!(serial_err.retry_class(), RetryClass::Transient);
    }
}

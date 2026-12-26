//! Unified transactional scoped idempotency store across SQLite and PostgreSQL.
//!
//! - Uses the hoisted [`IdempotencyReceipt<T>`] from `svrkit-core`.
//! - Delegates digest/kind binding verification to [`evaluate_digest_binding`].
//! - On PostgreSQL, acquires a transaction-scoped advisory lock (`pg_advisory_xact_lock`) keyed by
//!   SHA-256 of `(scope_kind, scope_key, resource_kind, idempotency_key)` before evaluating replay
//!   so concurrent duplicate requests serialize cleanly without spurious unique violations.
//! - Legacy UUID-bound `UNNEST` batch idempotency is retired in `0.6.0` (`D0.6-2`).

use serde::{Serialize, de::DeserializeOwned};
#[cfg(feature = "postgres")]
use svrkit_core::crypto::sha256;
use svrkit_core::{
    BoxFuture, DataIntegrityError, DigestBindingOutcome, EpochMs, IdempotencyKey,
    IdempotencyOutcome, IdempotencyReceipt, IdempotencyScope, IdempotentExecution,
    MAX_RECEIPT_CODE, MIN_RECEIPT_CODE, evaluate_digest_binding,
};

use crate::backend::DbBackend;
use crate::db::DbTx;
use crate::error::DbError;
use crate::migrations::Migration;
use crate::types::query;

/// Canonical table name storing scoped binary-digest idempotency receipts.
pub const IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

/// Maximum permitted byte length for `resource_kind`.
pub const MAX_RESOURCE_KIND_LEN: usize = 96;

/// Explicit SQLite DDL for `idempotency_receipts`.
pub const IDEMPOTENCY_RECEIPTS_SQLITE_DDL: &str = "\
CREATE TABLE IF NOT EXISTS idempotency_receipts (
    scope_kind TEXT NOT NULL DEFAULT 'GLOBAL',
    scope_key TEXT NOT NULL DEFAULT '',
    resource_kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    command_digest BLOB NOT NULL CHECK (length(command_digest) = 32),
    receipt_code BIGINT NOT NULL,
    receipt_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key)
);";

/// Explicit PostgreSQL DDL for `idempotency_receipts`.
pub const IDEMPOTENCY_RECEIPTS_POSTGRES_DDL: &str = "\
CREATE TABLE IF NOT EXISTS idempotency_receipts (
    scope_kind TEXT NOT NULL DEFAULT 'GLOBAL',
    scope_key TEXT NOT NULL DEFAULT '',
    resource_kind TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    command_digest BYTEA NOT NULL CHECK (octet_length(command_digest) = 32),
    receipt_code BIGINT NOT NULL,
    receipt_json TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL,
    PRIMARY KEY (scope_kind, scope_key, resource_kind, idempotency_key)
);";

/// Formats a validated [`IdempotencyScope`] into a deterministic scope string.
#[must_use]
pub fn scope_key_from_scope(scope: &IdempotencyScope) -> String {
    if scope.is_global() {
        "GLOBAL".to_owned()
    } else {
        format!("{}:{}", scope.scope_kind(), scope.scope_key())
    }
}

fn is_valid_resource_kind(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && value.len() <= MAX_RESOURCE_KIND_LEN
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn validate_scoped_receipt_code(raw: i64) -> Result<u16, DataIntegrityError> {
    if !(i64::from(MIN_RECEIPT_CODE)..=i64::from(MAX_RECEIPT_CODE)).contains(&raw) {
        return Err(DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "receipt_code",
            format!(
                "stored receipt code {raw} is outside storage bounds {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
            ),
        ));
    }
    u16::try_from(raw).map_err(|_| {
        DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "receipt_code",
            format!("stored receipt code {raw} cannot convert to u16"),
        )
    })
}

#[cfg(feature = "postgres")]
fn advisory_lock_key_i64(
    scope: &IdempotencyScope,
    resource_kind: &str,
    idempotency_key: &IdempotencyKey,
) -> i64 {
    let mut material = Vec::with_capacity(128);
    material.extend_from_slice(b"svrkit:idempotency:v1:");
    material.extend_from_slice(scope.scope_kind().as_bytes());
    material.push(0);
    material.extend_from_slice(scope.scope_key().as_bytes());
    material.push(0);
    material.extend_from_slice(resource_kind.as_bytes());
    material.push(0);
    material.extend_from_slice(idempotency_key.as_str().as_bytes());
    let digest = sha256(&material);
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(head)
}

/// Unified transactional scoped idempotency store operating on `&mut DbTx<'_>` across SQLite and
/// PostgreSQL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbIdempotencyStore;

impl DbIdempotencyStore {
    /// Creates a [`DbIdempotencyStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating `idempotency_receipts` for `backend`.
    #[must_use]
    pub const fn schema_ddl(&self, backend: DbBackend) -> &'static str {
        match backend {
            DbBackend::Sqlite => IDEMPOTENCY_RECEIPTS_SQLITE_DDL,
            DbBackend::Postgres => IDEMPOTENCY_RECEIPTS_POSTGRES_DDL,
        }
    }

    /// Constructs a dual-backend [`Migration`] creating `idempotency_receipts` at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::dual(
            version,
            "create_idempotency_receipts",
            IDEMPOTENCY_RECEIPTS_SQLITE_DDL,
            IDEMPOTENCY_RECEIPTS_POSTGRES_DDL,
        )
    }

    /// Evaluates `(scope, resource_kind, idempotency_key, command_digest)` against
    /// `idempotency_receipts` inside `tx`.
    pub async fn evaluate_replay<T: DeserializeOwned>(
        &self,
        tx: &mut DbTx<'_>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
    ) -> Result<IdempotencyOutcome<IdempotencyReceipt<T>>, DbError> {
        if !is_valid_resource_kind(resource_kind) {
            return Err(DbError::InvalidConfig(
                "resource_kind must be 1..=96 non-blank non-control bytes".to_owned(),
            ));
        }

        let row = query(
            "SELECT resource_kind, command_digest, receipt_code, receipt_json \
             FROM idempotency_receipts \
             WHERE scope_kind = $1 AND scope_key = $2 AND resource_kind = $3 AND idempotency_key = $4",
        )
        .bind(scope.scope_kind())
        .bind(scope.scope_key())
        .bind(resource_kind)
        .bind(idempotency_key)
        .fetch_optional(tx)
        .await?;

        let Some(row) = row else {
            return Ok(IdempotencyOutcome::New);
        };

        let stored_kind: String = row.try_get("resource_kind")?;
        let stored_digest_vec: Vec<u8> = row.try_get("command_digest")?;
        let stored_digest: [u8; 32] = stored_digest_vec.try_into().map_err(|_| {
            DataIntegrityError::new(
                IDEMPOTENCY_RECEIPTS_TABLE,
                "command_digest",
                "stored command_digest blob must be exactly 32 bytes",
            )
        })?;
        let stored_code_raw: i64 = row.try_get("receipt_code")?;
        let stored_json: String = row.try_get("receipt_json")?;

        let code = validate_scoped_receipt_code(stored_code_raw)?;
        match evaluate_digest_binding(resource_kind, command_digest, &stored_kind, &stored_digest)?
        {
            DigestBindingOutcome::Mismatch => Ok(IdempotencyOutcome::Mismatch),
            DigestBindingOutcome::Matched => {
                let payload: T = serde_json::from_str(&stored_json).map_err(|err| {
                    DataIntegrityError::decode(IDEMPOTENCY_RECEIPTS_TABLE, "receipt_json", err)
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
    pub async fn insert<T: Serialize>(
        &self,
        tx: &mut DbTx<'_>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
        created_at: EpochMs,
        receipt: &IdempotencyReceipt<T>,
    ) -> Result<(), DbError> {
        if !(MIN_RECEIPT_CODE..=MAX_RECEIPT_CODE).contains(&receipt.code) {
            return Err(DbError::InvalidReceiptCode { code: receipt.code });
        }
        if !is_valid_resource_kind(resource_kind) {
            return Err(DbError::InvalidConfig(
                "resource_kind must be 1..=96 non-blank non-control bytes".to_owned(),
            ));
        }
        let receipt_json =
            serde_json::to_string(&receipt.payload).map_err(DbError::ReceiptSerialization)?;

        query(
            "INSERT INTO idempotency_receipts \
             (scope_kind, scope_key, resource_kind, idempotency_key, command_digest, receipt_code, receipt_json, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(scope.scope_kind())
        .bind(scope.scope_key())
        .bind(resource_kind)
        .bind(idempotency_key)
        .bind(command_digest.as_slice())
        .bind(i64::from(receipt.code))
        .bind(receipt_json)
        .bind(created_at)
        .execute(tx)
        .await?;
        Ok(())
    }

    /// Executes `work` transactionally with scoped idempotency evaluation and receipt persistence.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit scoped idempotency coordinates without hidden ambient state"
    )]
    pub async fn execute<'tx, 'c, T, E, F>(
        &self,
        tx: &'tx mut DbTx<'c>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: &IdempotencyKey,
        command_digest: &[u8; 32],
        created_at: EpochMs,
        work: F,
    ) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
    where
        T: Serialize + DeserializeOwned + Send,
        E: From<DbError>,
        F: for<'w> FnOnce(&'w mut DbTx<'c>) -> BoxFuture<'w, Result<IdempotencyReceipt<T>, E>>,
    {
        #[cfg(feature = "postgres")]
        if let Some(pg_tx) = tx.as_postgres() {
            let lock_key = advisory_lock_key_i64(scope, resource_kind, idempotency_key);
            sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock($1)")
                .bind(lock_key)
                .execute(&mut **pg_tx)
                .await
                .map_err(DbError::from)
                .map_err(E::from)?;
        }

        match self
            .evaluate_replay::<T>(tx, scope, resource_kind, idempotency_key, command_digest)
            .await
            .map_err(E::from)?
        {
            IdempotencyOutcome::Replay(receipt) => Ok(IdempotentExecution::Replayed(receipt)),
            IdempotencyOutcome::Mismatch => Ok(IdempotentExecution::Mismatch),
            IdempotencyOutcome::New => {
                let receipt = work(tx).await?;
                self.insert(
                    tx,
                    scope,
                    resource_kind,
                    idempotency_key,
                    command_digest,
                    created_at,
                    &receipt,
                )
                .await
                .map_err(E::from)?;
                Ok(IdempotentExecution::Executed(receipt))
            }
        }
    }

    /// Convenience helper handling an optional [`IdempotencyKey`]:
    /// - `Some(key)` -> runs [`Self::execute`] with replay/mismatch/persistence.
    /// - `None` -> runs `work(tx)` directly and wraps the receipt in [`IdempotentExecution::Executed`].
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit scoped idempotency coordinates without hidden ambient state"
    )]
    pub async fn execute_optional<'tx, 'c, T, E, F>(
        &self,
        tx: &'tx mut DbTx<'c>,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: Option<&IdempotencyKey>,
        command_digest: &[u8; 32],
        created_at: EpochMs,
        work: F,
    ) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
    where
        T: Serialize + DeserializeOwned + Send,
        E: From<DbError>,
        F: for<'w> FnOnce(&'w mut DbTx<'c>) -> BoxFuture<'w, Result<IdempotencyReceipt<T>, E>>,
    {
        match idempotency_key {
            Some(key) => {
                self.execute(
                    tx,
                    scope,
                    resource_kind,
                    key,
                    command_digest,
                    created_at,
                    work,
                )
                .await
            }
            None => Ok(IdempotentExecution::Executed(work(tx).await?)),
        }
    }
}

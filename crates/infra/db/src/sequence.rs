//! Unified transactional monotonic sequence counter store across SQLite and PostgreSQL.
//!
//! Uses a single portable `INSERT ... ON CONFLICT (seq_name) DO UPDATE ... RETURNING last_value`
//! statement inside `&mut DbTx<'_>`, so sequence increments roll back atomically if the enclosing
//! business transaction aborts.

use svrkit_core::DataIntegrityError;

use crate::backend::DbBackend;
use crate::db::DbTx;
use crate::error::DbError;
use crate::migrations::Migration;
use crate::types::query;

/// Canonical infrastructure table storing monotonic named sequence counters.
pub const DB_SEQUENCES_TABLE: &str = "db_sequences";

/// Maximum permitted byte length for a sequence name.
pub const MAX_SEQUENCE_NAME_LEN: usize = 96;

/// Portable SQLite & PostgreSQL DDL for `db_sequences`.
pub const DB_SEQUENCES_DDL: &str = "\
CREATE TABLE IF NOT EXISTS db_sequences (
    seq_name TEXT PRIMARY KEY,
    last_value BIGINT NOT NULL
);";

fn validate_sequence_name(seq_name: &str) -> Result<(), DbError> {
    let trimmed = seq_name.trim();
    if trimmed.is_empty()
        || seq_name != trimmed
        || seq_name.len() > MAX_SEQUENCE_NAME_LEN
        || seq_name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(DbError::InvalidConfig(format!(
            "sequence name must be 1..={MAX_SEQUENCE_NAME_LEN} trimmed non-control bytes"
        )));
    }
    Ok(())
}

fn decode_positive_sequence(seq_name: &str, raw: i64) -> Result<u64, DbError> {
    if raw <= 0 {
        return Err(DbError::Corrupt(DataIntegrityError::new(
            DB_SEQUENCES_TABLE,
            "last_value",
            format!("sequence `{seq_name}` has non-positive persisted value {raw}"),
        )));
    }
    u64::try_from(raw).map_err(|_| {
        DbError::Corrupt(DataIntegrityError::new(
            DB_SEQUENCES_TABLE,
            "last_value",
            format!("sequence `{seq_name}` value {raw} cannot convert to u64"),
        ))
    })
}

/// Unified transactional monotonic sequence store operating on `&mut DbTx<'_>` across SQLite and
/// PostgreSQL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbSequenceStore;

impl DbSequenceStore {
    /// Creates a [`DbSequenceStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating `db_sequences` for `backend`.
    #[must_use]
    pub const fn schema_ddl(&self, _backend: DbBackend) -> &'static str {
        DB_SEQUENCES_DDL
    }

    /// Constructs a dual-backend [`Migration`] creating `db_sequences` at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_db_sequences", DB_SEQUENCES_DDL)
    }

    /// Atomically increments `seq_name` inside `tx` and returns the new monotonic value (`>= 1`).
    pub async fn next(&self, tx: &mut DbTx<'_>, seq_name: &str) -> Result<u64, DbError> {
        validate_sequence_name(seq_name)?;
        let val: i64 = query(
            "INSERT INTO db_sequences (seq_name, last_value) \
             VALUES ($1, 1) \
             ON CONFLICT (seq_name) DO UPDATE SET last_value = db_sequences.last_value + 1 \
             RETURNING last_value",
        )
        .bind(seq_name)
        .fetch_scalar(tx)
        .await?;
        decode_positive_sequence(seq_name, val)
    }

    /// Returns the current persisted value of `seq_name` inside `tx`, or `None` if uninitialized.
    pub async fn current(&self, tx: &mut DbTx<'_>, seq_name: &str) -> Result<Option<u64>, DbError> {
        validate_sequence_name(seq_name)?;
        let val: Option<i64> = query("SELECT last_value FROM db_sequences WHERE seq_name = $1")
            .bind(seq_name)
            .fetch_optional_scalar(tx)
            .await?;
        match val {
            Some(raw) => Ok(Some(decode_positive_sequence(seq_name, raw)?)),
            None => Ok(None),
        }
    }
}

#![forbid(unsafe_code)]
//! Unified `sqlx` 0.8 SQLite and PostgreSQL database foundation for `svrkit`:
//! - Orthogonal `sqlite` / `postgres` / `outbox` / `money` features (`default = []`)
//! - Transparent [`Db`] & [`DbTx`] supporting single-transaction commits across business tables,
//!   [`DbIdempotencyStore`], [`DbOutboxStore`], and mechanism `Sql*Store` adapters
//! - SQLite WAL (`1` `BEGIN IMMEDIATE` writer + `N` `PRAGMA query_only = ON` readers) and
//!   cancellation-safe `:memory:` single keep-alive mode
//! - Hardened PostgreSQL sessions (`SET search_path = pg_catalog, "{app_schema}"`, clamped
//!   timeouts, `after_release` cleanliness verification, optional [`postgres::RuntimeRolePolicy`])
//! - Zero-`sqlx`-in-core strong-type decoding ([`DbRow`], [`FromDbColumn`], [`DbText`], [`DbInt`])
//!   failing closed to [`svrkit_core::DataIntegrityError`] (`500 corrupt_fact`)

pub mod backend;
pub mod config;
pub mod db;
pub mod error;
pub mod idempotency;
pub mod identifier;
pub mod migrations;
#[cfg(feature = "outbox")]
pub mod outbox;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod retry;
pub mod sequence;
#[cfg(feature = "sqlite")]
mod sqlite;
pub mod sqlstate;
pub mod types;

#[cfg(test)]
mod tests;

pub use backend::{DbBackend, DbExecResult, SynchronousMode, WriteLockWaitStats};
pub use config::{
    DEFAULT_BUSY_TIMEOUT, DEFAULT_IDLE_IN_TX_TIMEOUT, DEFAULT_LOCK_TIMEOUT,
    DEFAULT_POOL_ACQUIRE_TIMEOUT, DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_LIFETIME,
    DEFAULT_READ_POOL_SIZE, DEFAULT_STATEMENT_TIMEOUT, DbConfig, MAX_IDLE_IN_TX_TIMEOUT_MS,
    MAX_LOCK_TIMEOUT_MS, MAX_STATEMENT_TIMEOUT_MS, MIN_IDLE_IN_TX_TIMEOUT_MS, MIN_LOCK_TIMEOUT_MS,
    MIN_STATEMENT_TIMEOUT_MS, PgPoolConfig, PgSearchPath, PgSessionConfig, SqlitePoolConfig,
    build_after_release_health_sql, build_session_init_sql, clamp_timeout_ms,
};
pub use db::{Db, DbTx};
pub use error::{DbError, classify_db_error_chain_in_phase};
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use error::{DbSqlxError, classify_sqlx_error, classify_sqlx_error_in_phase};
pub use idempotency::{
    DbIdempotencyStore, IDEMPOTENCY_RECEIPTS_POSTGRES_DDL, IDEMPOTENCY_RECEIPTS_SQLITE_DDL,
    IDEMPOTENCY_RECEIPTS_TABLE, MAX_RESOURCE_KIND_LEN, scope_key_from_scope,
};
pub use identifier::{
    IdentifierError, MAX_PG_IDENTIFIER_LEN, QualifiedTable, validate_pg_identifier,
    validate_role_name,
};
pub use migrations::{
    AppliedMigration, DbMigrator, Migration, MigrationReport, SCHEMA_MIGRATIONS_TABLE,
    apply_migrations_in_tx, load_applied_migrations, migration_checksum_sha256, plan_migrations,
};
#[cfg(feature = "outbox")]
pub use outbox::{
    DbOutboxError, DbOutboxPoolStore, DbOutboxStore, OUTBOX_JOBS_DDL, OUTBOX_JOBS_TABLE,
    outbox_jobs_migration,
};
pub use retry::{
    TxIsolation, TxReplayability, TxRetryDecision, TxRetryError, TxRetryPolicy,
    compute_retry_backoff, decide_tx_retry, retry_idempotent_tx, retry_read_only_tx, retry_tx,
};
pub use sequence::{DB_SEQUENCES_DDL, DB_SEQUENCES_TABLE, DbSequenceStore, MAX_SEQUENCE_NAME_LEN};
pub use sqlstate::{classify_sqlite_code_in_phase, classify_sqlstate, classify_sqlstate_in_phase};
pub use svrkit_core::{IdempotencyReceipt, IdempotentExecution};
pub use types::{
    DbInt, DbNullValue, DbQuery, DbRow, DbText, DbValue, FromDbColumn, FromDbRow, IntoDbValue,
    query,
};

#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sqlx;

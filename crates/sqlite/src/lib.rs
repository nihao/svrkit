#![forbid(unsafe_code)]
//! Hardened standalone SQLite infrastructure engine for `svrkit`:
//! - [`uri`]: pure SQLite URI parsing & validation preserving `mode`, `cache`, and `vfs` query
//!   parameters while rejecting contradictory or unsafe flags.
//! - [`config`] & [`pool`]: hardened 1-writer + N-reader [`SqlitePoolHandle`] with 100%-private
//!   [`SqlitePoolConfig`], `acquire_timeout` wired onto both pools, WAL mode enforcement for files,
//!   and isolated named shared-cache `:memory:` databases eliminating read/write self-deadlock.
//! - [`tx`]: capability-inverted [`SqliteTxEnv`] trait and concrete [`SqliteTx`].
//! - [`code`] & [`error`]: phase-aware [`classify_sqlite_error`] and fail-closed [`SqliteError`].
//! - [`migrations`]: `_schema_migrations` verified via `svrkit-core`.
//! - [`idempotency`]: principal-scoped `idempotency_receipts` with `expires_at_ms` TTL index,
//!   purging, and Rust 2024 `AsyncFnMut` [`idempotent_write_tx`].
//!
//! # Non-Goals
//! - Zero HTTP/Axum dependencies (`R2`).
//! - Owns ONLY infrastructure tables (`_schema_migrations`, `idempotency_receipts`) (`R5`).

pub mod code;
pub mod config;
pub mod error;
pub mod idempotency;
pub mod migrations;
pub mod pool;
pub mod tx;
pub mod uri;

pub use code::{
    SQLITE_BUSY, SQLITE_CONSTRAINT, SQLITE_IOERR, SQLITE_LOCKED, SQLITE_PROTOCOL,
    classify_sqlite_code_in_phase, is_retryable_sqlite_lock_code, parse_primary_sqlite_code,
};
pub use config::{
    DEFAULT_ACQUIRE_TIMEOUT, DEFAULT_BUSY_TIMEOUT, DEFAULT_MAX_READ_CONNECTIONS,
    DEFAULT_WAL_AUTOCHECKPOINT, SqlitePoolConfig, SqliteSynchronous,
};
pub use error::{SqliteError, classify_sqlite_error, decode_checked_int};
pub use idempotency::{
    DEFAULT_IDEMPOTENCY_TTL, DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS, IDEMPOTENCY_RECEIPTS_DDL,
    IDEMPOTENCY_RECEIPTS_TABLE, IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest,
    idempotency_migration, idempotent_write_tx, purge_expired_idempotency_receipts,
};
pub use migrations::{
    AppliedSqliteMigration, DEFAULT_MIGRATION_NAMESPACE, MigrationReport, SCHEMA_MIGRATIONS_TABLE,
    SqliteMigration, apply_migrations, apply_migrations_in_conn, ensure_migrations_table,
    load_applied_migrations,
};
pub use pool::{ResolvedSqliteOptions, SqlitePoolHandle, resolve_connect_options};
pub use tx::{SqliteTx, SqliteTxEnv};
pub use uri::{ParsedSqliteUri, SqliteUriCache, SqliteUriError, SqliteUriMode};

//! Hardened standalone SQLite WAL engine (1-writer + N-reader), `SqliteTxEnv` capability
//! inversion, namespaced migrations, TTL `idempotent_write_tx`, and transactional outbox
//! (`SqliteOutboxTxExt`).

pub mod code;
pub mod config;
pub mod error;
pub mod idempotency;
pub mod migrations;
pub mod outbox;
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
    IDEMPOTENCY_RECEIPTS_DDL, IDEMPOTENCY_RECEIPTS_TABLE, IdempotentTxRequest,
    idempotency_migration, idempotent_write_tx, purge_expired_idempotency_receipts,
};
pub use migrations::{
    SCHEMA_MIGRATIONS_TABLE, apply_migrations, apply_migrations_in_conn, ensure_migrations_table,
    load_applied_migrations,
};
pub use outbox::{
    OUTBOX_JOBS_DDL as SQLITE_OUTBOX_JOBS_DDL, OUTBOX_JOBS_TABLE as SQLITE_OUTBOX_JOBS_TABLE,
    SqliteOutboxRepo, SqliteOutboxStore, SqliteOutboxTxExt,
    outbox_migration as sqlite_outbox_migration,
};
pub use pool::{ResolvedSqliteOptions, SqlitePoolHandle, resolve_connect_options};
pub use tx::{SqliteTx, SqliteTxEnv};
pub use uri::{ParsedSqliteUri, SqliteUriCache, SqliteUriError, SqliteUriMode};

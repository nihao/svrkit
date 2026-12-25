#![forbid(unsafe_code)]
//! SQLite WAL connection pool, strictly ordered SHA-256 transactional migrations, and
//! in-transaction scoped idempotency helpers for `svrkit`.
//!
//! # Architecture
//!
//! - **File mode**: `1` dedicated `IMMEDIATE` write connection (serialized with microsecond
//!   [`WriteLockWaitStats`]) + `N` round-robin WAL read-only connections (`PRAGMA query_only = ON`).
//! - **`:memory:` mode**: `1` shared connection for fast deterministic unit tests, still enforcing
//!   `PRAGMA query_only = ON` guards on read paths.
//! - **Non-blocking async offload**: synchronous closure APIs (`read`, `read_tx`, `write_tx`)
//!   paired with on-demand `*_async` methods running on Tokio's blocking pool with `tracing`
//!   context propagation.
//! - **No hidden business schema ownership**: the adapter only manages `_schema_migrations` when
//!   [`SqlitePool::migrate`] is invoked; receipt table DDL is exposed explicitly via
//!   [`IDEMPOTENCY_RECORDS_DDL`] and [`idempotency_records_migration`].
//!
//! # Examples
//!
//! ```
//! use serde::{Deserialize, Serialize};
//! use svrkit_core::{ApplicationError, IdempotencyKey, compute_payload_sha256};
//! use svrkit_sqlite::{
//!     IdempotencyReceipt, IdempotentExecution, Migration, SqliteIdempotencySpec, SqlitePool,
//!     execute_idempotent, idempotency_records_migration,
//! };
//!
//! #[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
//! struct CreatedItem { id: i64 }
//!
//! let pool = SqlitePool::open_in_memory()?;
//! pool.migrate(&[
//!     idempotency_records_migration(1),
//!     Migration::new(2, "items", "CREATE TABLE items (id INTEGER PRIMARY KEY);"),
//! ])?;
//!
//! let key = IdempotencyKey::parse_printable_128("req-1")?;
//! let digest = compute_payload_sha256(&"create-item")?;
//! let out = pool.write_tx::<_, ApplicationError, _>(|tx| {
//!     let spec = SqliteIdempotencySpec::new("GLOBAL", &key, "create_item", &digest, 1_700_000_000_000);
//!     execute_idempotent(tx, &spec, |tx| {
//!         tx.execute("INSERT INTO items (id) VALUES (1)", [])
//!             .map_err(svrkit_sqlite::SqliteError::from)?;
//!         Ok(IdempotencyReceipt::with_code(201, CreatedItem { id: 1 }))
//!     })
//! })?;
//! assert_eq!(
//!     out,
//!     IdempotentExecution::Executed(IdempotencyReceipt::with_code(201, CreatedItem { id: 1 }))
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod error;
#[cfg(any(feature = "iam-identity", feature = "iam-access"))]
pub mod iam;
pub mod idempotency;
pub mod migrations;
pub mod outbox;
pub mod pool;
mod pure;
#[cfg(feature = "workflow")]
pub mod workflow;

pub use rusqlite;

pub use error::{
    SqliteError, classify_rusqlite_error, classify_rusqlite_error_in_phase,
    classify_sqlite_error_chain, classify_sqlite_error_chain_in_phase,
};
#[cfg(feature = "iam-access")]
pub use iam::MAX_AUTHZ_AUDIT_LIST_LIMIT;
#[cfg(feature = "iam-identity")]
pub use iam::{NewSqliteSession, SqliteRefreshOutcome};
#[cfg(any(feature = "iam-identity", feature = "iam-access"))]
pub use iam::{SqliteIamError, SqliteIamStore};
pub use idempotency::{
    DEFAULT_RECEIPT_CODE, IDEMPOTENCY_RECORDS_DDL, IDEMPOTENCY_RECORDS_TABLE, IdempotencyReceipt,
    IdempotentExecution, MAX_RECEIPT_CODE, MIN_RECEIPT_CODE, SCOPED_IDEMPOTENCY_RECEIPTS_DDL,
    SCOPED_IDEMPOTENCY_RECEIPTS_TABLE, SqliteIdempotencySpec, SqliteIdempotencyStore,
    ensure_idempotency_records_table, execute_idempotent, execute_optional_idempotent,
    idempotency_record_exists, idempotency_records_migration, lookup_idempotency_record,
    store_idempotency_record,
};
pub use migrations::{SCHEMA_MIGRATIONS_TABLE, apply_migrations_in_tx, load_applied_migrations};
pub use outbox::{
    OUTBOX_JOBS_DDL, OUTBOX_JOBS_TABLE, SqliteOutboxError, SqliteOutboxStore,
    SqlitePoolOutboxStore, ensure_outbox_jobs_table, outbox_jobs_migration,
};
pub use pool::{
    DEFAULT_BUSY_TIMEOUT, DEFAULT_READ_POOL_SIZE, SqliteConfig, SqlitePool, SynchronousMode,
    WriteLockWaitStats,
};
pub use pure::{
    AppliedMigration, Migration, MigrationReport, migration_checksum_sha256, plan_migrations,
    scope_key_from_scope,
};
#[cfg(feature = "workflow")]
pub use workflow::{
    SqliteWorkflowError, SqliteWorkflowStore, WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE,
    WORKFLOW_SCHEMA_DDL, ensure_workflow_tables, workflow_schema_migration,
};

#![forbid(unsafe_code)]
//! Transactional outbox engine (`R2` infra) for `svrkit`:
//! - [`model`]: pure zero-I/O outbox types, topic/key validation, and deterministic retry backoff.
//! - [`typed`]: strongly-typed [`TypedOutboxJob`] encoding/decoding bound to a compile-time topic.
//! - [`worker`]: concurrent `Semaphore` + `JoinSet` [`OutboxWorker`] with per-job heartbeat lease
//!   renewal, immediate abort on lease loss, intra-process [`OutboxWakeup`] notification, and
//!   read-only idle probing (`has_due_jobs`).
//! - [`pg`] (`postgres` feature): native PostgreSQL `"{schema}".outbox_jobs` DDL, [`PgOutboxStore`],
//!   and blanket [`PgOutboxTxExt`] over `svrkit_pg::PgTxEnv`.
//! - [`sqlite`] (`sqlite` feature): SQLite `outbox_jobs` DDL, read-probe-backed
//!   [`SqliteOutboxStore`], and blanket [`SqliteOutboxTxExt`] over `svrkit_sqlite::SqliteTxEnv`.
//!
//! # Non-Goals
//! - Zero HTTP/Axum dependencies (`R2`).
//! - Zero `DynOutboxStore` dynamic dispatch wrapper (database adapters compose statically).

pub mod model;
#[cfg(feature = "postgres")]
pub mod pg;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod typed;
pub mod worker;

pub use model::{
    MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN, MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN,
    OutboxBatchSummary, OutboxDispatchOutcome, OutboxEnqueueOutcome, OutboxFailure,
    OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy, OutboxStatus, OutboxTopic,
    OutboxValidationError, decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};
#[cfg(feature = "postgres")]
pub use pg::{
    OUTBOX_JOBS_TABLE as PG_OUTBOX_JOBS_TABLE, PgOutboxError, PgOutboxRepo, PgOutboxStore,
    PgOutboxTxExt, outbox_jobs_ddl as pg_outbox_jobs_ddl, outbox_migration as pg_outbox_migration,
};
#[cfg(feature = "sqlite")]
pub use sqlite::{
    OUTBOX_JOBS_DDL as SQLITE_OUTBOX_JOBS_DDL, OUTBOX_JOBS_TABLE as SQLITE_OUTBOX_JOBS_TABLE,
    SqliteOutboxError, SqliteOutboxRepo, SqliteOutboxStore, SqliteOutboxTxExt,
    outbox_migration as sqlite_outbox_migration,
};
pub use typed::{TypedOutboxError, TypedOutboxJob};
pub use worker::{
    DEFAULT_OUTBOX_JOB_TIMEOUT, OutboxStore, OutboxWakeup, OutboxWorker, OutboxWorkerConfig,
};

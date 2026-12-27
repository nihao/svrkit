#![forbid(unsafe_code)]
//! Hardened database engines for `svrkit`:
//! - [`shared`]: backend-agnostic transactional outbox model, typed jobs, and concurrent
//!   heartbeat [`OutboxWorker`] (zero runtime backend-erasure wrappers).
//! - [`pg`] (`postgres` feature): native PostgreSQL pool (`CatalogOnly` `search_path = pg_catalog`),
//!   [`pg::PgTxEnv`] / [`pg::PgTx`], schema-qualified migrations, principal-scoped
//!   `idempotent_write_tx`, sealed hash-chain audit ledger (`PgAuditTxExt`), and `PgOutboxTxExt`.
//! - [`sqlite`] (`sqlite` feature): hardened 1-writer + N-reader WAL SQLite pool,
//!   [`sqlite::SqliteTxEnv`] / [`sqlite::SqliteTx`], namespaced migrations, TTL
//!   `idempotent_write_tx`, and `SqliteOutboxTxExt`.
//!
//! # Non-Goals
//! - Zero HTTP/Axum dependencies.
//! - Zero runtime backend-erasure wrappers (`Db`/`DbTx`/`DbQuery`/`DbRow`).
//! - Owns ONLY infrastructure tables (`_schema_migrations`, `idempotency_receipts`,
//!   `audit_log_entries`, `outbox_jobs`).

#[cfg(feature = "postgres")]
pub mod pg;
pub mod shared;
#[cfg(feature = "sqlite")]
pub mod sqlite;

pub use shared::outbox::{
    DEFAULT_OUTBOX_JOB_TIMEOUT, MAX_OUTBOX_DEDUP_KEY_LEN, MAX_OUTBOX_ERROR_LEN,
    MAX_OUTBOX_OWNER_LEN, MAX_OUTBOX_TOPIC_LEN, OutboxBatchSummary, OutboxDispatchOutcome,
    OutboxEnqueueOutcome, OutboxFailure, OutboxFailureAction, OutboxJob, OutboxJobSpec,
    OutboxRetryPolicy, OutboxStatus, OutboxStore, OutboxTopic, OutboxValidationError, OutboxWakeup,
    OutboxWorker, OutboxWorkerConfig, TypedOutboxError, TypedOutboxJob, decide_outbox_failure,
    sanitize_outbox_error, validate_outbox_dedup_key, validate_outbox_job_id,
    validate_outbox_owner,
};

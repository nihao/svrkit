#![forbid(unsafe_code)]
//! Hardened PostgreSQL infrastructure engine for `svrkit`:
//! - [`schema`]: validated [`PgSchema`], [`QualifiedTable`], and `pg_catalog`-first [`PgSearchPath`].
//! - [`timestamp`]: zero-`chrono` native PostgreSQL `TIMESTAMPTZ` wire codec ([`PgTimestamptz`]).
//! - [`config`] & [`pool`]: hardened [`PgPoolHandle`] with 100%-private [`PgPoolConfig`],
//!   session pinning (`SET search_path = pg_catalog`), clamped timeouts, zero extra
//!   `after_release` network RTT, and lightweight readiness probe.
//! - [`roles`]: startup-only 3-role `pg_catalog` least-privilege verification.
//! - [`tx`]: capability-inverted [`PgTxEnv`] trait and concrete [`PgTx`].
//! - [`sqlstate`] & [`error`]: [`PgSqlState`], phase-aware [`classify_pg_error`], and fail-closed
//!   [`PgError`].
//! - [`migrations`]: schema-qualified `"{schema}"._schema_migrations` verified via `svrkit-core`.
//! - [`idempotency`]: principal-scoped `"{schema}".idempotency_receipts` with Rust 2024
//!   `AsyncFnMut` `40001`/`40P01` retry and fail-closed `DuringCommit` `UnknownOutcome` handling.
//! - [`outbox`]: native PostgreSQL `"{schema}".outbox_jobs` with dual partial indexes,
//!   deterministic `FOR UPDATE SKIP LOCKED` claiming, `renew_lease` heartbeats, and
//!   [`PgOutboxTxExt`].
//! - [`audit`]: hash-chained tamper-evident `"{schema}".audit_log_entries`, pure
//!   [`verify_audit_chain`], and [`PgAuditTxExt`].
//!
//! # Non-Goals
//! - Zero HTTP/Axum dependencies (`R2`).
//! - Owns ONLY infrastructure tables (`_schema_migrations`, `idempotency_receipts`,
//!   `outbox_jobs`, `audit_log_entries`) (`R5`).

pub mod audit;
pub mod config;
pub mod error;
pub mod idempotency;
pub mod migrations;
pub mod outbox;
pub mod pool;
pub mod roles;
pub mod schema;
pub mod sqlstate;
pub mod timestamp;
pub mod tx;

pub use audit::{
    AUDIT_GENESIS_PREV_HASH, AUDIT_LOG_ENTRIES_TABLE, AuditChainTamperError, AuditEntryDraft,
    AuditLogEntry, MAX_AUDIT_ID_LEN, MAX_AUDIT_TOKEN_LEN, PgAuditError, PgAuditRepo, PgAuditTxExt,
    audit_log_entries_ddl, audit_migration, compute_audit_entry_hash, verify_audit_chain,
    verify_audit_chain_segment,
};
pub use config::{
    DEFAULT_IDLE_IN_TX_TIMEOUT, DEFAULT_LOCK_TIMEOUT, DEFAULT_POOL_ACQUIRE_TIMEOUT,
    DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_LIFETIME, DEFAULT_STATEMENT_TIMEOUT,
    PgDatabaseConfig, PgPoolConfig, PgSessionConfig, clamp_timeout_ms,
};
pub use error::{PgError, classify_pg_error, extract_sqlstate};
pub use idempotency::{
    DEFAULT_IDEMPOTENCY_TTL, DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS, IDEMPOTENCY_RECEIPTS_TABLE,
    IdempotencyPrincipal, IdempotentTxConfig, IdempotentTxRequest, idempotency_migration,
    idempotency_receipts_ddl, idempotent_write_tx, purge_expired_idempotency_receipts,
};
pub use migrations::{
    AppliedPgMigration, MigrationReport, PgMigration, SCHEMA_MIGRATIONS_TABLE, apply_migrations,
    apply_migrations_in_conn, ensure_migrations_table, load_applied_migrations,
};
pub use outbox::{
    OUTBOX_JOBS_TABLE, PgOutboxError, PgOutboxRepo, PgOutboxStore, PgOutboxTxExt, outbox_jobs_ddl,
    outbox_migration,
};
pub use pool::{PgPoolHandle, build_pool_options};
pub use roles::{
    RoleVerificationReport, RuntimeRolePolicy, TablePrivilegeRule, TablePrivileges,
    assert_runtime_role, verify_runtime_role,
};
pub use schema::{
    MAX_PG_IDENTIFIER_LEN, PgIdentifierError, PgSchema, PgSearchPath, QualifiedTable,
    validate_pg_identifier,
};
pub use sqlstate::{PgSqlState, classify_sqlstate_in_phase};
pub use timestamp::{PG_EPOCH_UNIX_MICROS, PgTimestamptz};
pub use tx::{PgTx, PgTxEnv, PgTxIsolation};

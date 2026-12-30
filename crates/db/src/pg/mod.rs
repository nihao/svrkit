//! Hardened PostgreSQL engine (`CatalogOnly` `search_path = pg_catalog`), `PgTxEnv` capability
//! inversion, native `PgTimestamptz`, schema-qualified migrations, principal-scoped
//! `idempotent_write_tx`, sealed hash-chain audit ledger (`PgAuditTxExt`), and transactional
//! outbox (`PgOutboxTxExt`).

mod audit;
mod audit_chain;
mod config;
mod error;
mod idempotency;
mod migrations;
mod outbox;
mod pool;
mod roles;
mod schema;
mod sqlstate;
mod timestamp;
mod tx;

pub use audit::{
    AUDIT_LOG_ENTRIES_TABLE, AuditEntryDraft, MAX_AUDIT_SEGMENT_LIMIT, PgAuditRepo, PgAuditTxExt,
    audit_log_entries_ddl, audit_migration,
};
pub use audit_chain::{
    AUDIT_GENESIS_PREV_HASH, AuditChainTamperError, AuditLogEntry, MAX_AUDIT_ID_LEN,
    MAX_AUDIT_TOKEN_LEN, compute_audit_entry_hash, verify_audit_chain, verify_audit_chain_segment,
};
pub use config::{
    DEFAULT_IDLE_IN_TX_TIMEOUT, DEFAULT_LOCK_TIMEOUT, DEFAULT_POOL_ACQUIRE_TIMEOUT,
    DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_LIFETIME, DEFAULT_STATEMENT_TIMEOUT,
    MAX_IDLE_IN_TX_TIMEOUT_MS, MAX_LOCK_TIMEOUT_MS, MAX_STATEMENT_TIMEOUT_MS,
    MIN_IDLE_IN_TX_TIMEOUT_MS, MIN_LOCK_TIMEOUT_MS, MIN_STATEMENT_TIMEOUT_MS, PgPoolConfig,
    clamp_timeout_ms,
};
pub use error::{PgError, classify_pg_error, decode_checked_int, extract_sqlstate};
pub use idempotency::{
    IDEMPOTENCY_RECEIPTS_TABLE, IdempotentTxRequest, idempotency_migration,
    idempotency_receipts_ddl, idempotent_write_tx, purge_expired_idempotency_receipts,
};
pub use migrations::{
    SCHEMA_MIGRATIONS_TABLE, apply_migrations, apply_migrations_in_conn, ensure_migrations_table,
    load_applied_migrations,
};
pub use outbox::{
    OUTBOX_JOBS_TABLE as PG_OUTBOX_JOBS_TABLE, PgOutboxRepo, PgOutboxStore, PgOutboxTxExt,
    outbox_jobs_ddl as pg_outbox_jobs_ddl, outbox_migration as pg_outbox_migration,
};
pub use pool::PgPoolHandle;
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

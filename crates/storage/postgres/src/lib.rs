#![forbid(unsafe_code)]
//! Hardened PostgreSQL pool, least-privilege role verification, migration inventory readiness,
//! `UNNEST` bound assertions, advisory-lock scoped idempotency receipts, and fail-closed
//! transaction retry helpers for `svrkit`.

pub mod error;
#[cfg(any(feature = "iam-identity", feature = "iam-access"))]
pub mod iam;
pub mod idempotency;
pub mod migrations;
pub mod outbox;
pub mod pool;
mod pure;
pub mod retry;
pub mod roles;
pub mod sqlstate;
pub mod timestamp;
#[doc(hidden)]
pub mod unnest;

pub use error::{PgError, PgSqlxError};
#[cfg(feature = "iam-access")]
pub use iam::MAX_AUTHZ_AUDIT_LIST_LIMIT;
#[cfg(feature = "iam-identity")]
pub use iam::{NewPgSession, PgRefreshOutcome};
#[cfg(any(feature = "iam-identity", feature = "iam-access"))]
pub use iam::{PgIamError, PgIamStore};
#[expect(
    deprecated,
    reason = "re-export deprecated IdempotencyReceipt alias until 0.5"
)]
pub use idempotency::{
    IdempotencyReceipt, IdempotencyReplay, IdempotencyRequest, NewIdempotencyReceipt,
    PgIdempotencyError, PgIdempotencyReceipt, PgIdempotencyStore,
};
pub use migrations::{
    expected_migrations_from_migrator, load_applied_migrations, verify_migration_inventory,
};
pub use outbox::{
    OUTBOX_JOBS_TABLE, PgOutboxError, PgOutboxFailure, PgOutboxStore, PgPoolOutboxStore,
};
pub use pool::{
    AFTER_RELEASE_HEALTH_SQL, DEFAULT_POOL_ACQUIRE_TIMEOUT, DEFAULT_POOL_IDLE_TIMEOUT,
    DEFAULT_POOL_MAX_LIFETIME, PgPoolConfig, ReadinessCheckConfig, begin_read_snapshot,
    check_connection_clean, check_database_readiness, connect_pool, connect_pool_with_options,
    connect_pool_with_role_check, database_readiness_probe, hardened_pool_options, ping_pool,
    register_database_readiness_probe,
};
#[expect(
    deprecated,
    reason = "re-export deprecated AppliedMigration alias until 0.5"
)]
pub use pure::{
    AppliedMigration, CanonicalLockKey, DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE,
    DEFAULT_IDEMPOTENCY_LOCK_NAMESPACE, DEFAULT_IDLE_IN_TX_TIMEOUT, DEFAULT_LOCK_TIMEOUT,
    DEFAULT_STATEMENT_TIMEOUT, DEFAULT_UNNEST_MAX_ROWS, ExpectedMigration, IdentifierError,
    MAX_IDLE_IN_TX_TIMEOUT_MS, MAX_LOCK_TIMEOUT_MS, MAX_PG_BIND_PARAMETERS, MAX_PG_IDENTIFIER_LEN,
    MAX_RESOURCE_KIND_LEN, MAX_STATEMENT_TIMEOUT_MS, MIN_IDLE_IN_TX_TIMEOUT_MS,
    MIN_LOCK_TIMEOUT_MS, MIN_STATEMENT_TIMEOUT_MS, MigrationDrift, PgAppliedMigration,
    PgSessionConfig, QualifiedTable, TxIsolation, TxReplayability, TxRetryDecision, TxRetryPolicy,
    UnnestBoundsError, UnnestColumnLen, advisory_lock_resource_kind, build_session_init_sql,
    canonical_batch_lock_keys, check_unnest_bounds, clamp_timeout_ms, compute_retry_backoff,
    decide_tx_retry, evaluate_migration_inventory, is_valid_resource_kind,
    is_valid_storage_idempotency_key, validate_pg_identifier, validate_role_name,
};
#[expect(
    deprecated,
    reason = "re-export deprecated BoxTxFuture alias until 0.5"
)]
pub use retry::{
    BoxTxFuture, TxRetryError, classify_pg_error_chain, classify_pg_error_chain_in_phase,
    classify_sqlx_error, classify_sqlx_error_in_phase, retry_idempotent_tx, retry_read_only_tx,
    retry_transaction, retry_transaction_with,
};
pub use roles::{
    DbPrivilegePolicy, RoleVerificationReport, RuntimeRolePolicy, TablePrivilegeRule,
    TablePrivileges, assert_runtime_role, verify_runtime_role,
};
pub use sqlstate::{classify_sqlstate, classify_sqlstate_in_phase};
pub use timestamp::{PG_EPOCH_UNIX_MICROS, PgTimestamp};

/// Re-exported `sqlx` crate for downstream callers sharing the exact PostgreSQL driver version.
pub use sqlx;

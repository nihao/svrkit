//! Pure, zero-I/O, zero-Tokio decision kernels and validated value types for
//! `svrkit-postgres` (`SK-AR-02`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use svrkit_core::{CommitPhase, IdempotencyScope, RetryClass};
use thiserror::Error;

/// Conservative PostgreSQL bind parameter ceiling per query (`i16::MAX`).
pub const MAX_PG_BIND_PARAMETERS: usize = 32_767;

/// Default maximum row count permitted in a single `UNNEST` batch.
pub const DEFAULT_UNNEST_MAX_ROWS: usize = 10_000;

/// Maximum byte length of a PostgreSQL unquoted identifier (`NAMEDATALEN - 1`).
pub const MAX_PG_IDENTIFIER_LEN: usize = 63;

/// Maximum byte length of an idempotency `resource_kind` value (compatible with schema checks).
pub const MAX_RESOURCE_KIND_LEN: usize = 96;

/// Minimum clamped `statement_timeout` in milliseconds (never `0`, which disables PG timeouts).
pub const MIN_STATEMENT_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `statement_timeout` in milliseconds (`5` minutes).
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 300_000;

/// Minimum clamped `lock_timeout` in milliseconds (never `0`, which disables PG timeouts).
pub const MIN_LOCK_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `lock_timeout` in milliseconds (`60` seconds).
pub const MAX_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Minimum clamped `idle_in_transaction_session_timeout` in milliseconds (never `0`).
pub const MIN_IDLE_IN_TX_TIMEOUT_MS: u64 = 50;
/// Maximum clamped `idle_in_transaction_session_timeout` in milliseconds (`60` seconds).
pub const MAX_IDLE_IN_TX_TIMEOUT_MS: u64 = 60_000;

/// Default hardened `statement_timeout` (`30s`).
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default hardened `lock_timeout` (`5s`).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default hardened `idle_in_transaction_session_timeout` (`10s`).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT: Duration = Duration::from_secs(10);

/// Default advisory-lock namespace for idempotency receipts.
pub const DEFAULT_IDEMPOTENCY_LOCK_NAMESPACE: &str = "database.idempotency";

/// Default maximum chunk size for batched `UNNEST` idempotency inserts (`1000 * 8 <= 30_000`).
pub const DEFAULT_IDEMPOTENCY_BATCH_CHUNK_SIZE: usize = 1_000;

/// Validation error for PostgreSQL identifiers, qualified table names, or role names.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentifierError {
    #[error(
        "invalid PostgreSQL identifier `{value}`: must match ^[a-z_][a-z0-9_]{{0,62}}$ (1..=63 bytes)"
    )]
    InvalidIdentifier { value: String },
    #[error("qualified PostgreSQL table name `{value}` must have the form `<schema>.<table>`")]
    InvalidQualifiedTable { value: String },
    #[error("invalid PostgreSQL role name: must be 1..=63 trimmed non-control characters")]
    InvalidRoleName,
}

/// Validates a strict unquoted lowercase PostgreSQL identifier (`^[a-z_][a-z0-9_]{0,62}$`).
pub fn validate_pg_identifier(value: &str) -> Result<(), IdentifierError> {
    let bytes = value.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    };
    if bytes.len() > MAX_PG_IDENTIFIER_LEN {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    }
    let first_ok = first.is_ascii_lowercase() || first == b'_';
    let rest_ok = rest
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(IdentifierError::InvalidIdentifier {
            value: value.to_owned(),
        });
    }
    Ok(())
}

/// Validates a PostgreSQL role name (`1..=63` bytes, no surrounding whitespace or control chars).
pub fn validate_role_name(role_name: &str) -> Result<(), IdentifierError> {
    if role_name.is_empty()
        || role_name.trim() != role_name
        || role_name.len() > MAX_PG_IDENTIFIER_LEN
        || role_name.chars().any(char::is_control)
    {
        return Err(IdentifierError::InvalidRoleName);
    }
    Ok(())
}

/// Validated schema-qualified PostgreSQL table name (`<schema>.<table>`).
///
/// Both parts are guaranteed to match `^[a-z_][a-z0-9_]{0,62}$`, making formatted schema-qualified
/// SQL safe under `search_path = pg_catalog`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QualifiedTable {
    schema: String,
    table: String,
}

impl QualifiedTable {
    /// Constructs a validated [`QualifiedTable`] from separate `schema` and `table` identifiers.
    pub fn new(schema: &str, table: &str) -> Result<Self, IdentifierError> {
        validate_pg_identifier(schema)?;
        validate_pg_identifier(table)?;
        Ok(Self {
            schema: schema.to_owned(),
            table: table.to_owned(),
        })
    }

    /// Parses a `<schema>.<table>` string into a validated [`QualifiedTable`].
    pub fn parse(raw: &str) -> Result<Self, IdentifierError> {
        let mut parts = raw.split('.');
        let (Some(schema), Some(table), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(IdentifierError::InvalidQualifiedTable {
                value: raw.to_owned(),
            });
        };
        Self::new(schema, table)
    }

    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    #[must_use]
    pub fn qualified_name(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }
}

impl fmt::Display for QualifiedTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.schema, self.table)
    }
}

/// Per-connection PostgreSQL session hardening parameters.
///
/// `search_path` is unconditionally pinned to `pg_catalog` on every connection.
/// Configured timeouts are clamped into safe non-zero millisecond bounds so a zero duration can
/// never accidentally disable PostgreSQL's server-side guards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgSessionConfig {
    pub statement_timeout: Option<Duration>,
    pub lock_timeout: Option<Duration>,
    pub idle_in_transaction_session_timeout: Option<Duration>,
}

impl PgSessionConfig {
    /// Hardened application defaults: `search_path = pg_catalog`, `statement_timeout = 30s`,
    /// `lock_timeout = 5s`, `idle_in_transaction_session_timeout = 10s`.
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            statement_timeout: Some(DEFAULT_STATEMENT_TIMEOUT),
            lock_timeout: Some(DEFAULT_LOCK_TIMEOUT),
            idle_in_transaction_session_timeout: Some(DEFAULT_IDLE_IN_TX_TIMEOUT),
        }
    }

    /// Administrative session defaults: pins `search_path = pg_catalog` without imposing short
    /// statement/lock timeouts (suitable for DDL/migrations).
    #[must_use]
    pub const fn admin() -> Self {
        Self {
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
        }
    }

    #[must_use]
    pub const fn with_statement_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.statement_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_lock_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.lock_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_in_transaction_session_timeout(
        mut self,
        timeout: Option<Duration>,
    ) -> Self {
        self.idle_in_transaction_session_timeout = timeout;
        self
    }
}

impl Default for PgSessionConfig {
    fn default() -> Self {
        Self::hardened()
    }
}

/// Clamps a duration to `[min_ms, max_ms]` milliseconds without overflow.
#[must_use]
pub fn clamp_timeout_ms(duration: Duration, min_ms: u64, max_ms: u64) -> u64 {
    let raw = u64::try_from(duration.as_millis()).unwrap_or(max_ms);
    raw.clamp(min_ms, max_ms)
}

/// Builds the deterministic `after_connect` SQL statement string for `session`.
///
/// Always starts with `SET search_path = pg_catalog;`.
#[must_use]
pub fn build_session_init_sql(session: &PgSessionConfig) -> String {
    let mut parts = vec!["SET search_path = pg_catalog".to_owned()];
    if let Some(timeout) = session.statement_timeout {
        let ms = clamp_timeout_ms(timeout, MIN_STATEMENT_TIMEOUT_MS, MAX_STATEMENT_TIMEOUT_MS);
        parts.push(format!("SET statement_timeout = '{ms}ms'"));
    }
    if let Some(timeout) = session.lock_timeout {
        let ms = clamp_timeout_ms(timeout, MIN_LOCK_TIMEOUT_MS, MAX_LOCK_TIMEOUT_MS);
        parts.push(format!("SET lock_timeout = '{ms}ms'"));
    }
    if let Some(timeout) = session.idle_in_transaction_session_timeout {
        let ms = clamp_timeout_ms(
            timeout,
            MIN_IDLE_IN_TX_TIMEOUT_MS,
            MAX_IDLE_IN_TX_TIMEOUT_MS,
        );
        parts.push(format!(
            "SET idle_in_transaction_session_timeout = '{ms}ms'"
        ));
    }
    let mut sql = parts.join("; ");
    sql.push(';');
    sql
}

/// Column length metadata passed to [`check_unnest_bounds`] and `assert_unnest_bounds!`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnnestColumnLen {
    pub name: &'static str,
    pub len: usize,
}

/// Pure validation error returned by [`check_unnest_bounds`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UnnestBoundsError {
    #[error("UNNEST max_rows must be greater than zero")]
    ZeroMaxRows,
    #[error("UNNEST requires at least one parallel column slice")]
    EmptyColumns,
    #[error(
        "UNNEST bind parameter count {total} ({columns} columns + {extra_params} extra) exceeds PostgreSQL limit {MAX_PG_BIND_PARAMETERS}"
    )]
    BindParameterLimitExceeded {
        columns: usize,
        extra_params: usize,
        total: usize,
    },
    #[error(
        "UNNEST column length mismatch: `{column}` has {actual} elements, expected {expected} (matching `{first_column}`)"
    )]
    ColumnLengthMismatch {
        first_column: &'static str,
        column: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("UNNEST batch row count {rows} exceeds max_rows {max_rows}")]
    MaxRowsExceeded { rows: usize, max_rows: usize },
}

/// Validates parallel `UNNEST` column slices against equal length, `max_rows`, and PostgreSQL's
/// bind parameter ceiling (`columns.len() + extra_params <= MAX_PG_BIND_PARAMETERS`).
pub fn check_unnest_bounds(
    columns: &[UnnestColumnLen],
    max_rows: usize,
    extra_params: usize,
) -> Result<usize, UnnestBoundsError> {
    if max_rows == 0 {
        return Err(UnnestBoundsError::ZeroMaxRows);
    }
    let Some((first, rest)) = columns.split_first() else {
        return Err(UnnestBoundsError::EmptyColumns);
    };
    let total = columns.len().saturating_add(extra_params);
    if total > MAX_PG_BIND_PARAMETERS {
        return Err(UnnestBoundsError::BindParameterLimitExceeded {
            columns: columns.len(),
            extra_params,
            total,
        });
    }
    for col in rest {
        if col.len != first.len {
            return Err(UnnestBoundsError::ColumnLengthMismatch {
                first_column: first.name,
                column: col.name,
                expected: first.len,
                actual: col.len,
            });
        }
    }
    if first.len > max_rows {
        return Err(UnnestBoundsError::MaxRowsExceeded {
            rows: first.len,
            max_rows,
        });
    }
    Ok(first.len)
}

/// Expected migration entry in the application's compiled migration inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMigration {
    pub version: i64,
    pub checksum: Vec<u8>,
}

/// Applied migration row loaded from the database migration ledger table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgAppliedMigration {
    pub version: i64,
    pub success: bool,
    pub checksum: Vec<u8>,
}

/// Deprecated alias for [`PgAppliedMigration`].
#[deprecated(since = "0.4.0", note = "use `PgAppliedMigration` instead")]
pub type AppliedMigration = PgAppliedMigration;

/// Structured mismatch detected while auditing applied migrations against expected inventory.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MigrationDrift {
    #[error("migration ledger table `{table}` does not exist")]
    LedgerMissing { table: String },
    #[error("applied migration version {version} is marked unsuccessful")]
    FailedMigration { version: i64 },
    #[error("duplicate applied migration version {version} in ledger")]
    DuplicateAppliedVersion { version: i64 },
    #[error("duplicate expected migration version {version} in inventory")]
    DuplicateExpectedVersion { version: i64 },
    #[error("expected migration version {version} has not been applied")]
    MissingMigration { version: i64 },
    #[error("unexpected applied migration version {version} not present in process inventory")]
    UnexpectedMigration { version: i64 },
    #[error("checksum mismatch for applied migration version {version}")]
    ChecksumMismatch { version: i64 },
}

/// Pure comparator verifying that `applied` migrations exactly match `expected` (all successful,
/// exact version set, exact checksums).
pub fn evaluate_migration_inventory(
    applied: &[PgAppliedMigration],
    expected: &[ExpectedMigration],
) -> Result<(), MigrationDrift> {
    let mut applied_map = BTreeMap::new();
    for row in applied {
        if !row.success {
            return Err(MigrationDrift::FailedMigration {
                version: row.version,
            });
        }
        if applied_map
            .insert(row.version, row.checksum.as_slice())
            .is_some()
        {
            return Err(MigrationDrift::DuplicateAppliedVersion {
                version: row.version,
            });
        }
    }

    let mut expected_map = BTreeMap::new();
    for exp in expected {
        if expected_map
            .insert(exp.version, exp.checksum.as_slice())
            .is_some()
        {
            return Err(MigrationDrift::DuplicateExpectedVersion {
                version: exp.version,
            });
        }
    }

    for (&version, &expected_checksum) in &expected_map {
        let Some(&applied_checksum) = applied_map.get(&version) else {
            return Err(MigrationDrift::MissingMigration { version });
        };
        if applied_checksum != expected_checksum {
            return Err(MigrationDrift::ChecksumMismatch { version });
        }
    }

    for &version in applied_map.keys() {
        if !expected_map.contains_key(&version) {
            return Err(MigrationDrift::UnexpectedMigration { version });
        }
    }

    Ok(())
}

/// Validates a non-blank `resource_kind` (`1..=96` bytes, no control characters).
#[must_use]
pub fn is_valid_resource_kind(resource_kind: &str) -> bool {
    !resource_kind.trim().is_empty()
        && resource_kind.len() <= MAX_RESOURCE_KIND_LEN
        && !resource_kind.chars().any(char::is_control)
}

/// Validates an idempotency key for storage (non-blank, `1..=160` bytes, no control chars).
#[must_use]
pub fn is_valid_storage_idempotency_key(key: &str) -> bool {
    !key.trim().is_empty()
        && key.len() <= svrkit_core::idempotency::MAX_SAFE_IDEMPOTENCY_KEY_LEN
        && !key.chars().any(char::is_control)
}

/// Returns the resource-kind component used in advisory lock derivation:
/// - `GLOBAL` scope locks across resource kinds using `""` (compatible with global key lock semantics).
/// - Non-global scopes include `resource_kind` in the lock tuple.
#[must_use]
pub fn advisory_lock_resource_kind<'a>(
    scope: &IdempotencyScope,
    resource_kind: &'a str,
) -> &'a str {
    if scope.is_global() { "" } else { resource_kind }
}

/// Canonical deterministic lock key tuple `(lock_resource_kind, idempotency_key)` for sorting
/// multi-key batches before issuing `pg_advisory_xact_lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalLockKey<'a> {
    pub lock_resource_kind: &'a str,
    pub idempotency_key: &'a str,
}

/// Deduplicates and sorts `(resource_kind, idempotency_key)` pairs into a canonical deterministic
/// lock acquisition order for `scope`.
#[must_use]
pub fn canonical_batch_lock_keys<'a>(
    scope: &IdempotencyScope,
    pairs: &[(&'a str, &'a str)],
) -> Vec<CanonicalLockKey<'a>> {
    let set: BTreeSet<CanonicalLockKey<'a>> = pairs
        .iter()
        .map(|&(resource_kind, idempotency_key)| CanonicalLockKey {
            lock_resource_kind: advisory_lock_resource_kind(scope, resource_kind),
            idempotency_key,
        })
        .collect();
    set.into_iter().collect()
}

/// Explicit replayability contract for transaction execution.
///
/// Only transactions explicitly declared [`TxReplayability::ReadOnly`] or
/// [`TxReplayability::Idempotent`] are ever retried on transient errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxReplayability {
    /// Mutation is not safely replayable; executes at most once and never retries.
    NonReplayable,
    /// Read-only transaction (`READ ONLY`); safe to retry full transaction on transient errors.
    ReadOnly,
    /// Idempotent mutation (e.g. guarded by idempotency receipts); safe to retry full transaction
    /// on explicit pre-commit transient errors or server-confirmed rollback (`40001`/`40P01`).
    Idempotent,
}

impl TxReplayability {
    #[must_use]
    pub const fn is_replayable(self) -> bool {
        matches!(self, Self::ReadOnly | Self::Idempotent)
    }

    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// PostgreSQL transaction isolation level used by the transaction retry helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum TxIsolation {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl TxIsolation {
    /// Returns the exact SQL `BEGIN ...` statement for this isolation level and replayability.
    #[must_use]
    pub const fn begin_sql(self, replayability: TxReplayability) -> &'static str {
        match (self, replayability.is_read_only()) {
            (Self::ReadCommitted, false) => "BEGIN ISOLATION LEVEL READ COMMITTED",
            (Self::ReadCommitted, true) => "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY",
            (Self::RepeatableRead, false) => "BEGIN ISOLATION LEVEL REPEATABLE READ",
            (Self::RepeatableRead, true) => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            (Self::Serializable, false) => "BEGIN ISOLATION LEVEL SERIALIZABLE",
            (Self::Serializable, true) => "BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY",
        }
    }
}

/// Value-typed retry policy for PostgreSQL transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRetryPolicy {
    pub max_attempts: u32,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub isolation: TxIsolation,
}

impl Default for TxRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(25),
            max_backoff: Duration::from_millis(500),
            isolation: TxIsolation::ReadCommitted,
        }
    }
}

impl TxRetryPolicy {
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = if max_attempts == 0 { 1 } else { max_attempts };
        self
    }

    #[must_use]
    pub const fn with_backoff(mut self, initial: Duration, max: Duration) -> Self {
        self.initial_backoff = initial;
        self.max_backoff = max;
        self
    }

    #[must_use]
    pub const fn with_isolation(mut self, isolation: TxIsolation) -> Self {
        self.isolation = isolation;
        self
    }

    #[must_use]
    pub const fn effective_max_attempts(self) -> u32 {
        if self.max_attempts == 0 {
            1
        } else {
            self.max_attempts
        }
    }
}

/// Pure outcome of deciding whether a failed transaction attempt should retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRetryDecision {
    Retry { backoff: Duration },
    Stop { class: RetryClass },
}

/// Computes deterministic capped exponential backoff for 1-indexed `attempt`.
#[must_use]
pub fn compute_retry_backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    if initial.is_zero() || max.is_zero() {
        return Duration::ZERO;
    }
    let exp = attempt.saturating_sub(1).min(20);
    let factor = 1_u32 << exp;
    let scaled = initial.saturating_mul(factor);
    if scaled > max { max } else { scaled }
}

/// Pure fail-closed transaction retry decision.
///
/// Invariants:
/// - [`TxReplayability::NonReplayable`] NEVER retries.
/// - [`RetryClass::Permanent`] and [`RetryClass::UnknownOutcome`] NEVER retry.
/// - Only explicit [`RetryClass::Transient`] errors on replayable transactions retry up to
///   `policy.effective_max_attempts()`.
#[must_use]
pub fn decide_tx_retry(
    replayability: TxReplayability,
    attempt: u32,
    policy: TxRetryPolicy,
    _phase: CommitPhase,
    class: RetryClass,
) -> TxRetryDecision {
    if !replayability.is_replayable() {
        return TxRetryDecision::Stop { class };
    }
    if !class.may_retry_safely() {
        return TxRetryDecision::Stop { class };
    }
    if attempt >= policy.effective_max_attempts() {
        return TxRetryDecision::Stop { class };
    }
    TxRetryDecision::Retry {
        backoff: compute_retry_backoff(attempt, policy.initial_backoff, policy.max_backoff),
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use super::*;

    #[test]
    fn session_init_sql_pins_search_path_and_clamps_timeouts() {
        let low = build_session_init_sql(
            &PgSessionConfig::hardened()
                .with_statement_timeout(Some(Duration::ZERO))
                .with_lock_timeout(Some(Duration::from_millis(1)))
                .with_idle_in_transaction_session_timeout(Some(Duration::from_millis(5))),
        );
        assert_eq!(
            low,
            "SET search_path = pg_catalog; SET statement_timeout = '50ms'; SET lock_timeout = '50ms'; SET idle_in_transaction_session_timeout = '50ms';"
        );

        let high = build_session_init_sql(
            &PgSessionConfig::hardened()
                .with_statement_timeout(Some(Duration::from_secs(9_999)))
                .with_lock_timeout(Some(Duration::from_secs(999)))
                .with_idle_in_transaction_session_timeout(Some(Duration::MAX)),
        );
        assert_eq!(
            high,
            "SET search_path = pg_catalog; SET statement_timeout = '300000ms'; SET lock_timeout = '60000ms'; SET idle_in_transaction_session_timeout = '60000ms';"
        );

        let admin = build_session_init_sql(&PgSessionConfig::admin());
        assert_eq!(admin, "SET search_path = pg_catalog;");
    }

    #[test]
    fn qualified_table_and_role_validation_rejects_injection_and_invalid_names() {
        let tbl = QualifiedTable::parse("database.idempotency_receipts").unwrap();
        assert_eq!(tbl.schema(), "database");
        assert_eq!(tbl.table(), "idempotency_receipts");
        assert_eq!(tbl.qualified_name(), "database.idempotency_receipts");

        assert!(QualifiedTable::new("database", "_sqlx_migrations").is_ok());

        for bad in [
            "",
            "idempotency_receipts",
            "a.b.c",
            "Public.users",
            "1abc.users",
            "public.users; DROP TABLE x",
            "public.users--",
            "public.\"users\"",
        ] {
            assert!(
                QualifiedTable::parse(bad).is_err(),
                "expected error for `{bad}`"
            );
        }

        let max_ident = "a".repeat(MAX_PG_IDENTIFIER_LEN);
        let over_ident = "a".repeat(MAX_PG_IDENTIFIER_LEN + 1);
        assert!(validate_pg_identifier(&max_ident).is_ok());
        assert!(validate_pg_identifier(&over_ident).is_err());

        assert!(validate_role_name("app_runtime").is_ok());
        for bad_role in ["", " app", "app ", "app\nrole", &over_ident] {
            assert!(validate_role_name(bad_role).is_err());
        }
    }

    #[test]
    fn check_unnest_bounds_enforces_lengths_max_rows_and_parameter_ceiling() {
        let cols = [
            UnnestColumnLen { name: "a", len: 3 },
            UnnestColumnLen { name: "b", len: 3 },
        ];
        assert_eq!(check_unnest_bounds(&cols, 3, 0), Ok(3));
        assert_eq!(check_unnest_bounds(&cols, 10, 2), Ok(3));

        assert_eq!(
            check_unnest_bounds(&cols, 0, 0),
            Err(UnnestBoundsError::ZeroMaxRows)
        );
        assert_eq!(
            check_unnest_bounds(&[], 10, 0),
            Err(UnnestBoundsError::EmptyColumns)
        );
        assert_eq!(
            check_unnest_bounds(&cols, 2, 0),
            Err(UnnestBoundsError::MaxRowsExceeded {
                rows: 3,
                max_rows: 2,
            })
        );
        assert_eq!(
            check_unnest_bounds(&cols, 10, MAX_PG_BIND_PARAMETERS),
            Err(UnnestBoundsError::BindParameterLimitExceeded {
                columns: 2,
                extra_params: MAX_PG_BIND_PARAMETERS,
                total: MAX_PG_BIND_PARAMETERS + 2,
            })
        );

        let mismatch = [
            UnnestColumnLen { name: "a", len: 3 },
            UnnestColumnLen { name: "b", len: 2 },
        ];
        assert_eq!(
            check_unnest_bounds(&mismatch, 10, 0),
            Err(UnnestBoundsError::ColumnLengthMismatch {
                first_column: "a",
                column: "b",
                expected: 3,
                actual: 2,
            })
        );
    }

    #[test]
    fn migration_inventory_evaluation_catches_all_drift_modes() {
        let exp = vec![
            ExpectedMigration {
                version: 1,
                checksum: vec![1, 2, 3],
            },
            ExpectedMigration {
                version: 2,
                checksum: vec![4, 5, 6],
            },
        ];
        let ok = vec![
            PgAppliedMigration {
                version: 1,
                success: true,
                checksum: vec![1, 2, 3],
            },
            PgAppliedMigration {
                version: 2,
                success: true,
                checksum: vec![4, 5, 6],
            },
        ];
        assert_eq!(evaluate_migration_inventory(&ok, &exp), Ok(()));

        // Failed migration
        let mut failed = ok.clone();
        failed[1].success = false;
        assert_eq!(
            evaluate_migration_inventory(&failed, &exp),
            Err(MigrationDrift::FailedMigration { version: 2 })
        );

        // Missing migration
        assert_eq!(
            evaluate_migration_inventory(&ok[..1], &exp),
            Err(MigrationDrift::MissingMigration { version: 2 })
        );

        // Unexpected migration
        let mut extra = ok.clone();
        extra.push(PgAppliedMigration {
            version: 3,
            success: true,
            checksum: vec![7],
        });
        assert_eq!(
            evaluate_migration_inventory(&extra, &exp),
            Err(MigrationDrift::UnexpectedMigration { version: 3 })
        );

        // Checksum mismatch
        let mut tampered = ok;
        tampered[0].checksum = vec![9, 9, 9];
        assert_eq!(
            evaluate_migration_inventory(&tampered, &exp),
            Err(MigrationDrift::ChecksumMismatch { version: 1 })
        );
    }

    #[test]
    fn canonical_batch_lock_keys_sorts_and_deduplicates_deterministically() {
        let scoped = IdempotencyScope::new("TENANT", "t-1").unwrap();
        let a = canonical_batch_lock_keys(&scoped, &[("B", "k2"), ("A", "k1"), ("B", "k2")]);
        let b = canonical_batch_lock_keys(&scoped, &[("A", "k1"), ("B", "k2")]);
        assert_eq!(a, b);
        assert_eq!(
            a,
            vec![
                CanonicalLockKey {
                    lock_resource_kind: "A",
                    idempotency_key: "k1",
                },
                CanonicalLockKey {
                    lock_resource_kind: "B",
                    idempotency_key: "k2",
                },
            ]
        );

        // GLOBAL scope normalizes lock_resource_kind to "" across resource kinds.
        let global = canonical_batch_lock_keys(
            &IdempotencyScope::GLOBAL,
            &[("ORDER", "k2"), ("INVOICE", "k1"), ("SHIPMENT", "k1")],
        );
        assert_eq!(
            global,
            vec![
                CanonicalLockKey {
                    lock_resource_kind: "",
                    idempotency_key: "k1",
                },
                CanonicalLockKey {
                    lock_resource_kind: "",
                    idempotency_key: "k2",
                },
            ]
        );
    }

    #[test]
    fn decide_tx_retry_never_retries_permanent_unknown_or_non_replayable() {
        let policy = TxRetryPolicy::default()
            .with_max_attempts(3)
            .with_backoff(Duration::from_millis(10), Duration::from_millis(30));

        // NonReplayable never retries even on Transient.
        assert_eq!(
            decide_tx_retry(
                TxReplayability::NonReplayable,
                1,
                policy,
                CommitPhase::BeforeCommit,
                RetryClass::Transient,
            ),
            TxRetryDecision::Stop {
                class: RetryClass::Transient,
            }
        );

        // Permanent and UnknownOutcome never retry even on Idempotent/ReadOnly.
        for replayability in [TxReplayability::ReadOnly, TxReplayability::Idempotent] {
            for class in [RetryClass::Permanent, RetryClass::UnknownOutcome] {
                assert_eq!(
                    decide_tx_retry(replayability, 1, policy, CommitPhase::DuringCommit, class),
                    TxRetryDecision::Stop { class }
                );
            }
        }

        // Transient on replayable retries with capped exponential backoff until max_attempts.
        assert_eq!(
            decide_tx_retry(
                TxReplayability::Idempotent,
                1,
                policy,
                CommitPhase::BeforeCommit,
                RetryClass::Transient,
            ),
            TxRetryDecision::Retry {
                backoff: Duration::from_millis(10),
            }
        );
        assert_eq!(
            decide_tx_retry(
                TxReplayability::Idempotent,
                2,
                policy,
                CommitPhase::BeforeCommit,
                RetryClass::Transient,
            ),
            TxRetryDecision::Retry {
                backoff: Duration::from_millis(20),
            }
        );
        assert_eq!(
            decide_tx_retry(
                TxReplayability::Idempotent,
                3,
                policy,
                CommitPhase::BeforeCommit,
                RetryClass::Transient,
            ),
            TxRetryDecision::Stop {
                class: RetryClass::Transient,
            }
        );
    }
}

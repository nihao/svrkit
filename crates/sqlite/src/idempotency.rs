//! Principal-scoped transactional idempotency (`idempotency_receipts`) with `expires_at_ms`
//! indexing, TTL purging, and Rust 2024 `AsyncFnMut` [`idempotent_write_tx`] retrying transient
//! `SQLITE_BUSY`/`SQLITE_LOCKED` conflicts before commit while never blind-retrying
//! `CommitPhase::DuringCommit` `UnknownOutcome` failures.

use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};
use sqlx::SqliteConnection;
use svrkit_core::{
    CommitPhase, DataIntegrityError, EpochMs, IdempotencyKey, IdempotencyOutcome,
    IdempotencyReceipt, IdempotentExecution, PrincipalId, SafeDiagnosticError,
    StoredIdempotencyRecord, compute_payload_sha256, evaluate_idempotency_replay,
    is_valid_visible_token,
};

use crate::error::SqliteError;
use crate::migrations::SqliteMigration;
use crate::pool::SqlitePoolHandle;
use crate::tx::{SqliteTx, SqliteTxEnv as _};

/// Canonical infrastructure table name for SQLite idempotency receipts.
pub const IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

/// Default maximum attempts for retryable SQLite lock conflicts (`3`).
pub const DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS: u32 = 3;
/// Hard upper bound on retry attempts (`10`).
pub const MAX_IDEMPOTENT_TX_ATTEMPTS: u32 = 10;
/// Default idempotency receipt retention TTL (`24h`).
pub const DEFAULT_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// DDL creating `idempotency_receipts` and its `expires_at_ms` TTL index.
pub const IDEMPOTENCY_RECEIPTS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS idempotency_receipts (\
    principal_scope TEXT NOT NULL, \
    operation TEXT NOT NULL, \
    idempotency_key TEXT NOT NULL, \
    request_sha256 TEXT NOT NULL, \
    status_code INTEGER NOT NULL, \
    response_body TEXT NOT NULL, \
    created_at_ms INTEGER NOT NULL, \
    expires_at_ms INTEGER NOT NULL, \
    PRIMARY KEY (principal_scope, operation, idempotency_key)\
);\n\
CREATE INDEX IF NOT EXISTS idx_idempotency_receipts_expires_at \
    ON idempotency_receipts (expires_at_ms);";

/// Returns the infrastructure [`SqliteMigration`] creating `idempotency_receipts`.
#[must_use]
pub fn idempotency_migration(version: i64) -> SqliteMigration {
    SqliteMigration::namespaced(
        "svrkit_sqlite_idempotency",
        version,
        "svrkit_sqlite_idempotency_receipts",
        IDEMPOTENCY_RECEIPTS_DDL,
    )
}

/// Principal scope binding for [`idempotent_write_tx`].
///
/// Requires [`Self::Authenticated`] by default so idempotency keys are strictly isolated per
/// authenticated [`PrincipalId`]; background non-user jobs must explicitly opt into
/// [`Self::SystemScope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdempotencyPrincipal<'a> {
    /// Authenticated caller principal (`principal:<id>`).
    Authenticated(&'a PrincipalId),
    /// Explicit non-user system scope (`system:<scope>`).
    SystemScope(&'a str),
}

impl IdempotencyPrincipal<'_> {
    /// Formats and validates the persisted `principal_scope` string.
    pub fn format_scope(self) -> Result<String, SqliteError> {
        match self {
            Self::Authenticated(pid) => Ok(format!("principal:{}", pid.as_str())),
            Self::SystemScope(scope) => {
                if !is_valid_visible_token(scope) || scope.len() > 128 {
                    return Err(SqliteError::InvalidConfig(
                        "system idempotency scope must be a valid non-empty ASCII token <= 128 bytes"
                            .to_owned(),
                    ));
                }
                Ok(format!("system:{scope}"))
            }
        }
    }

    fn principal_id(self) -> Option<PrincipalId> {
        match self {
            Self::Authenticated(pid) => Some(pid.clone()),
            Self::SystemScope(_) => None,
        }
    }
}

/// Configuration for [`idempotent_write_tx`] (100% private fields + builder).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdempotentTxConfig {
    max_attempts: u32,
    ttl: Duration,
}

impl Default for IdempotentTxConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl IdempotentTxConfig {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_attempts: DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS,
            ttl: DEFAULT_IDEMPOTENCY_TTL,
        }
    }

    /// Sets maximum execution attempts for retryable SQLite lock conflicts (clamped to `1..=10`).
    #[must_use]
    pub const fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = if max_attempts == 0 {
            1
        } else if max_attempts > MAX_IDEMPOTENT_TX_ATTEMPTS {
            MAX_IDEMPOTENT_TX_ATTEMPTS
        } else {
            max_attempts
        };
        self
    }

    /// Sets idempotency receipt retention TTL (defaults to 24h; must be non-zero).
    #[must_use]
    pub const fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }
}

/// Value-typed descriptor for an [`idempotent_write_tx`] execution (100% private fields).
#[derive(Debug, Clone, Copy)]
pub struct IdempotentTxRequest<'a, Cmd> {
    principal: IdempotencyPrincipal<'a>,
    operation: &'a str,
    idempotency_key: Option<&'a IdempotencyKey>,
    command: &'a Cmd,
    config: IdempotentTxConfig,
    correlation_id: Option<&'a str>,
}

impl<'a, Cmd> IdempotentTxRequest<'a, Cmd> {
    /// Creates an [`IdempotentTxRequest`] scoped to `principal` and `operation` with default
    /// [`IdempotentTxConfig`].
    #[must_use]
    pub const fn new(
        principal: IdempotencyPrincipal<'a>,
        operation: &'a str,
        command: &'a Cmd,
    ) -> Self {
        Self {
            principal,
            operation,
            idempotency_key: None,
            command,
            config: IdempotentTxConfig::new(),
            correlation_id: None,
        }
    }

    #[must_use]
    pub const fn with_idempotency_key(mut self, key: Option<&'a IdempotencyKey>) -> Self {
        self.idempotency_key = key;
        self
    }

    #[must_use]
    pub const fn with_config(mut self, config: IdempotentTxConfig) -> Self {
        self.config = config;
        self
    }

    #[must_use]
    pub const fn with_correlation_id(mut self, correlation_id: Option<&'a str>) -> Self {
        self.correlation_id = correlation_id;
        self
    }
}

/// Deletes up to `batch_limit` expired receipts (`expires_at_ms <= now`) from
/// `idempotency_receipts` and returns the number of purged rows.
pub async fn purge_expired_idempotency_receipts(
    conn: &mut SqliteConnection,
    now: EpochMs,
    batch_limit: u32,
) -> Result<u64, SqliteError> {
    let limit = i64::from(batch_limit.max(1));
    let res = sqlx::query(
        "DELETE FROM idempotency_receipts \
         WHERE rowid IN (\
             SELECT rowid FROM idempotency_receipts \
             WHERE expires_at_ms <= ?1 \
             ORDER BY expires_at_ms ASC \
             LIMIT ?2\
         )",
    )
    .bind(now.as_millis())
    .bind(limit)
    .execute(conn)
    .await?;
    Ok(res.rows_affected())
}

struct KeyedAttempt<'a> {
    principal_scope: &'a str,
    operation: &'a str,
    key: &'a str,
    request_sha256: &'a str,
    now: EpochMs,
    expires_at: EpochMs,
}

/// Executes a principal-scoped idempotent write transaction using a Rust 2024 re-entrant
/// `AsyncFnMut` closure.
///
/// - Automatically rolls back and re-enters `work` on retryable `SQLITE_BUSY`/`SQLITE_LOCKED`
///   conflicts up to `request.config.max_attempts()`.
/// - NEVER blind-retries `CommitPhase::DuringCommit` `UnknownOutcome` errors.
/// - Enforces strict principal isolation via [`IdempotencyPrincipal`].
pub async fn idempotent_write_tx<Cmd, T, E, F>(
    pool: &SqlitePoolHandle,
    request: &IdempotentTxRequest<'_, Cmd>,
    mut work: F,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    Cmd: Serialize,
    T: Serialize + DeserializeOwned + Send,
    E: From<SqliteError> + SafeDiagnosticError,
    F: for<'tx, 'c> AsyncFnMut(&'tx mut SqliteTx<'c>) -> Result<IdempotencyReceipt<T>, E>,
{
    let principal_scope = request.principal.format_scope().map_err(E::from)?;
    if !is_valid_visible_token(request.operation) || request.operation.len() > 128 {
        return Err(E::from(SqliteError::InvalidConfig(
            "operation must be a valid non-empty ASCII token <= 128 bytes".to_owned(),
        )));
    }
    if request.config.ttl.is_zero() {
        return Err(E::from(SqliteError::InvalidConfig(
            "idempotency TTL must be greater than zero".to_owned(),
        )));
    }

    let request_sha256 = compute_payload_sha256(request.command)
        .map_err(SqliteError::ReceiptSerialization)
        .map_err(E::from)?;

    let max_attempts = request.config.max_attempts.max(1);

    for attempt in 1..=max_attempts {
        let mut tx = pool
            .begin_with_context(request.principal.principal_id(), request.correlation_id)
            .await
            .map_err(E::from)?;
        let now = tx.clock().now_ms();
        let expires_at = now.saturating_add_duration(request.config.ttl);

        let attempt_res: Result<IdempotentExecution<IdempotencyReceipt<T>>, E> =
            match request.idempotency_key {
                None => match work(&mut tx).await {
                    Ok(receipt) => Ok(IdempotentExecution::Executed(receipt)),
                    Err(err) => Err(err),
                },
                Some(key) => {
                    let params = KeyedAttempt {
                        principal_scope: &principal_scope,
                        operation: request.operation,
                        key: key.as_str(),
                        request_sha256: &request_sha256,
                        now,
                        expires_at,
                    };
                    execute_with_key(&mut tx, &params, &mut work).await
                }
            };

        match attempt_res {
            Ok(outcome) => {
                let needs_commit = matches!(outcome, IdempotentExecution::Executed(_));
                if needs_commit {
                    match tx.commit().await {
                        Ok(()) => return Ok(outcome),
                        Err(sqlite_err) => {
                            if sqlite_err.is_retryable_lock_conflict() && attempt < max_attempts {
                                continue;
                            }
                            return Err(E::from(sqlite_err));
                        }
                    }
                } else {
                    let _ = tx.rollback().await;
                    return Ok(outcome);
                }
            }
            Err(err) => {
                let _ = tx.rollback().await;
                if err
                    .retry_class(CommitPhase::BeforeCommit)
                    .may_retry_safely()
                    && attempt < max_attempts
                {
                    continue;
                }
                return Err(err);
            }
        }
    }

    Err(E::from(SqliteError::InvalidConfig(
        "idempotent_write_tx exhausted attempts unexpectedly".to_owned(),
    )))
}

async fn execute_with_key<T, E, F>(
    tx: &mut SqliteTx<'_>,
    params: &KeyedAttempt<'_>,
    work: &mut F,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    T: Serialize + DeserializeOwned + Send,
    E: From<SqliteError>,
    F: for<'tx, 'c> AsyncFnMut(&'tx mut SqliteTx<'c>) -> Result<IdempotencyReceipt<T>, E>,
{
    if let Some(existing) = load_active_receipt(tx.conn(), params)
        .await
        .map_err(E::from)?
    {
        return project_replay::<T>(params.operation, params.request_sha256, existing)
            .map_err(E::from);
    }

    // Clear any expired receipt for the same PK before inserting the fresh execution.
    sqlx::query(
        "DELETE FROM idempotency_receipts \
         WHERE principal_scope = ?1 AND operation = ?2 AND idempotency_key = ?3 \
           AND expires_at_ms <= ?4",
    )
    .bind(params.principal_scope)
    .bind(params.operation)
    .bind(params.key)
    .bind(params.now.as_millis())
    .execute(tx.conn())
    .await
    .map_err(SqliteError::Database)
    .map_err(E::from)?;

    let receipt = work(tx).await?;
    let status_code = i64::from(receipt.code);
    let response_body = serde_json::to_string(&receipt.payload)
        .map_err(SqliteError::ReceiptSerialization)
        .map_err(E::from)?;

    let inserted = sqlx::query(
        "INSERT INTO idempotency_receipts \
            (principal_scope, operation, idempotency_key, request_sha256, status_code, response_body, created_at_ms, expires_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) \
         ON CONFLICT (principal_scope, operation, idempotency_key) DO NOTHING",
    )
    .bind(params.principal_scope)
    .bind(params.operation)
    .bind(params.key)
    .bind(params.request_sha256)
    .bind(status_code)
    .bind(response_body)
    .bind(params.now.as_millis())
    .bind(params.expires_at.as_millis())
    .execute(tx.conn())
    .await
    .map_err(SqliteError::Database)
    .map_err(E::from)?;

    if inserted.rows_affected() == 1 {
        return Ok(IdempotentExecution::Executed(receipt));
    }

    if let Some(existing) = load_active_receipt(tx.conn(), params)
        .await
        .map_err(E::from)?
    {
        return project_replay::<T>(params.operation, params.request_sha256, existing)
            .map_err(E::from);
    }

    Err(E::from(SqliteError::DataIntegrity(
        DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "idempotency_key",
            "ON CONFLICT DO NOTHING occurred without visible active receipt",
        ),
    )))
}

struct RawStoredReceipt {
    request_sha256: String,
    code: u16,
    payload_json: String,
}

async fn load_active_receipt(
    conn: &mut SqliteConnection,
    params: &KeyedAttempt<'_>,
) -> Result<Option<RawStoredReceipt>, SqliteError> {
    let row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT request_sha256, status_code, response_body \
         FROM idempotency_receipts \
         WHERE principal_scope = ?1 AND operation = ?2 AND idempotency_key = ?3 \
           AND expires_at_ms > ?4",
    )
    .bind(params.principal_scope)
    .bind(params.operation)
    .bind(params.key)
    .bind(params.now.as_millis())
    .fetch_optional(conn)
    .await?;

    let Some((request_sha256, status_code, payload_json)) = row else {
        return Ok(None);
    };
    let code = u16::try_from(status_code).map_err(|_| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "status_code",
            format!("invalid persisted status_code {status_code}"),
        ))
    })?;
    Ok(Some(RawStoredReceipt {
        request_sha256,
        code,
        payload_json,
    }))
}

fn project_replay<T: DeserializeOwned>(
    operation: &str,
    request_sha256: &str,
    stored: RawStoredReceipt,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, SqliteError> {
    let record = StoredIdempotencyRecord {
        operation,
        request_digest: &stored.request_sha256,
        payload_json: &stored.payload_json,
    };
    match evaluate_idempotency_replay::<T>(operation, request_sha256, Some(record))? {
        IdempotencyOutcome::Replay(payload) => Ok(IdempotentExecution::Replayed(
            IdempotencyReceipt::with_code(stored.code, payload),
        )),
        IdempotencyOutcome::Mismatch | IdempotencyOutcome::New => Ok(IdempotentExecution::Mismatch),
    }
}

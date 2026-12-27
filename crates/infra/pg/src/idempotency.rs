//! Principal-scoped transactional idempotency (`"{schema}".idempotency_receipts`) with
//! Rust 2024 `AsyncFnMut` re-entrant `40001`/`40P01` retry and fail-closed `DuringCommit`
//! `UnknownOutcome` protection.

use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgConnection;
use sqlx::types::Json as SqlxJson;
use svrkit_core::{
    CommitPhase, DataIntegrityError, EpochMs, IdempotencyKey, IdempotencyOutcome,
    IdempotencyReceipt, IdempotentExecution, PrincipalId, SafeDiagnosticError,
    StoredIdempotencyRecord, compute_payload_sha256, evaluate_idempotency_replay,
    is_valid_visible_token,
};

use crate::error::PgError;
use crate::migrations::PgMigration;
use crate::pool::PgPoolHandle;
use crate::schema::PgSchema;
use crate::timestamp::PgTimestamptz;
use crate::tx::{PgTx, PgTxEnv as _, PgTxIsolation};

/// Canonical infrastructure table name for idempotency receipts (always schema-qualified).
pub const IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

/// Default maximum attempts for retryable `40001`/`40P01` transaction aborts (`3`).
pub const DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS: u32 = 3;
/// Hard upper bound on retry attempts (`10`).
pub const MAX_IDEMPOTENT_TX_ATTEMPTS: u32 = 10;
/// Default idempotency receipt retention TTL (`24h`).
pub const DEFAULT_IDEMPOTENCY_TTL: Duration = Duration::from_secs(24 * 60 * 60);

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
    pub fn format_scope(self) -> Result<String, PgError> {
        match self {
            Self::Authenticated(pid) => Ok(format!("principal:{}", pid.as_str())),
            Self::SystemScope(scope) => {
                if !is_valid_visible_token(scope) || scope.len() > 128 {
                    return Err(PgError::InvalidConfig(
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
    isolation: PgTxIsolation,
}

impl Default for IdempotentTxConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS,
            ttl: DEFAULT_IDEMPOTENCY_TTL,
            isolation: PgTxIsolation::ReadCommitted,
        }
    }
}

impl IdempotentTxConfig {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_attempts: DEFAULT_IDEMPOTENT_TX_MAX_ATTEMPTS,
            ttl: DEFAULT_IDEMPOTENCY_TTL,
            isolation: PgTxIsolation::ReadCommitted,
        }
    }

    /// Sets maximum execution attempts for `40001`/`40P01` retries (clamped to `1..=10`).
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

    /// Sets PostgreSQL transaction isolation level.
    #[must_use]
    pub const fn with_isolation(mut self, isolation: PgTxIsolation) -> Self {
        self.isolation = isolation;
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

    #[must_use]
    pub const fn isolation(&self) -> PgTxIsolation {
        self.isolation
    }
}

/// Value-typed descriptor for an [`idempotent_write_tx`] execution (100% private fields).
#[derive(Debug, Clone, Copy)]
pub struct IdempotentTxRequest<'a, Cmd> {
    schema: &'a PgSchema,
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
        schema: &'a PgSchema,
        principal: IdempotencyPrincipal<'a>,
        operation: &'a str,
        command: &'a Cmd,
    ) -> Self {
        Self {
            schema,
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

/// Generates the schema-qualified DDL for `"{schema}".idempotency_receipts` and its expiry index.
pub fn idempotency_receipts_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let table = schema.qualify_table(IDEMPOTENCY_RECEIPTS_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {table} (\
            principal_scope TEXT NOT NULL, \
            operation TEXT NOT NULL, \
            idempotency_key TEXT NOT NULL, \
            request_sha256 TEXT NOT NULL, \
            status_code SMALLINT NOT NULL, \
            response_body JSONB NOT NULL, \
            created_at TIMESTAMPTZ NOT NULL, \
            expires_at TIMESTAMPTZ NOT NULL, \
            PRIMARY KEY (principal_scope, operation, idempotency_key)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_idempotency_receipts_expires_at \
            ON {table} (expires_at);"
    ))
}

/// Returns the infrastructure [`PgMigration`] creating `"{schema}".idempotency_receipts`.
pub fn idempotency_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = idempotency_receipts_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_pg_idempotency",
        version,
        "svrkit_pg_idempotency_receipts",
        ddl,
    ))
}

/// Deletes up to `batch_limit` expired receipts (`expires_at <= now`) from
/// `"{schema}".idempotency_receipts` and returns the number of purged rows.
pub async fn purge_expired_idempotency_receipts(
    conn: &mut PgConnection,
    schema: &PgSchema,
    now: EpochMs,
    batch_limit: u32,
) -> Result<u64, PgError> {
    let limit = i64::from(batch_limit.max(1));
    let table = schema.qualify_table(IDEMPOTENCY_RECEIPTS_TABLE)?;
    let sql = format!(
        "DELETE FROM {table} \
         WHERE ctid IN (\
             SELECT ctid FROM {table} \
             WHERE expires_at <= $1 \
             ORDER BY expires_at ASC \
             LIMIT $2\
         )"
    );
    let res = sqlx::query(&sql)
        .bind(PgTimestamptz::from_epoch_ms(now))
        .bind(limit)
        .execute(conn)
        .await?;
    Ok(res.rows_affected())
}

struct KeyedAttempt<'a> {
    qualified_table: &'a str,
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
/// - Automatically rolls back and re-enters `work` on retryable `40001` (`serialization_failure`)
///   or `40P01` (`deadlock_detected`) conflicts up to `request.config.max_attempts()`.
/// - NEVER blind-retries `CommitPhase::DuringCommit` `UnknownOutcome` errors.
/// - Enforces strict principal isolation via [`IdempotencyPrincipal`].
pub async fn idempotent_write_tx<Cmd, T, E, F>(
    pool: &PgPoolHandle,
    request: &IdempotentTxRequest<'_, Cmd>,
    mut work: F,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    Cmd: Serialize,
    T: Serialize + DeserializeOwned + Send,
    E: From<PgError> + SafeDiagnosticError,
    F: for<'tx, 'c> AsyncFnMut(&'tx mut PgTx<'c>) -> Result<IdempotencyReceipt<T>, E>,
{
    let principal_scope = request.principal.format_scope().map_err(E::from)?;
    if !is_valid_visible_token(request.operation) || request.operation.len() > 128 {
        return Err(E::from(PgError::InvalidConfig(
            "operation must be a valid non-empty ASCII token <= 128 bytes".to_owned(),
        )));
    }
    if request.config.ttl.is_zero() {
        return Err(E::from(PgError::InvalidConfig(
            "idempotency TTL must be greater than zero".to_owned(),
        )));
    }

    let request_sha256 = compute_payload_sha256(request.command)
        .map_err(PgError::ReceiptSerialization)
        .map_err(E::from)?;

    let table = request
        .schema
        .qualify_table(IDEMPOTENCY_RECEIPTS_TABLE)
        .map_err(PgError::from)
        .map_err(E::from)?;

    let max_attempts = request.config.max_attempts.max(1);

    for attempt in 1..=max_attempts {
        let mut tx = pool
            .begin_with_isolation(
                request.config.isolation,
                request.principal.principal_id(),
                request.correlation_id,
            )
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
                        qualified_table: &table,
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
                        Err(pg_err) => {
                            // NEVER blind-retry UnknownOutcome during commit!
                            if pg_err.is_retryable_tx_conflict() && attempt < max_attempts {
                                continue;
                            }
                            return Err(E::from(pg_err));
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

    Err(E::from(PgError::InvalidConfig(
        "idempotent_write_tx exhausted attempts unexpectedly".to_owned(),
    )))
}

async fn execute_with_key<T, E, F>(
    tx: &mut PgTx<'_>,
    params: &KeyedAttempt<'_>,
    work: &mut F,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    T: Serialize + DeserializeOwned + Send,
    E: From<PgError>,
    F: for<'tx, 'c> AsyncFnMut(&'tx mut PgTx<'c>) -> Result<IdempotencyReceipt<T>, E>,
{
    if let Some(existing) = load_active_receipt(tx.conn(), params)
        .await
        .map_err(E::from)?
    {
        return project_replay::<T>(params.operation, params.request_sha256, existing)
            .map_err(E::from);
    }

    // Clear any expired receipt for the same PK before inserting the fresh execution.
    let delete_expired_sql = format!(
        "DELETE FROM {} \
         WHERE principal_scope = $1 AND operation = $2 AND idempotency_key = $3 \
           AND expires_at <= $4",
        params.qualified_table
    );
    sqlx::query(&delete_expired_sql)
        .bind(params.principal_scope)
        .bind(params.operation)
        .bind(params.key)
        .bind(PgTimestamptz::from_epoch_ms(params.now))
        .execute(tx.conn())
        .await
        .map_err(PgError::Database)
        .map_err(E::from)?;

    let receipt = work(tx).await?;
    let status_code = i16::try_from(receipt.code).map_err(|_| {
        E::from(PgError::InvalidConfig(format!(
            "invalid receipt status_code {}",
            receipt.code
        )))
    })?;
    let response_value = serde_json::to_value(&receipt.payload)
        .map_err(PgError::ReceiptSerialization)
        .map_err(E::from)?;

    let insert_sql = format!(
        "INSERT INTO {} \
            (principal_scope, operation, idempotency_key, request_sha256, status_code, response_body, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
         ON CONFLICT (principal_scope, operation, idempotency_key) DO NOTHING",
        params.qualified_table
    );
    let inserted = sqlx::query(&insert_sql)
        .bind(params.principal_scope)
        .bind(params.operation)
        .bind(params.key)
        .bind(params.request_sha256)
        .bind(status_code)
        .bind(SqlxJson(response_value))
        .bind(PgTimestamptz::from_epoch_ms(params.now))
        .bind(PgTimestamptz::from_epoch_ms(params.expires_at))
        .execute(tx.conn())
        .await
        .map_err(PgError::Database)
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

    Err(E::from(PgError::DataIntegrity(DataIntegrityError::new(
        IDEMPOTENCY_RECEIPTS_TABLE,
        "idempotency_key",
        "ON CONFLICT DO NOTHING occurred without visible active receipt",
    ))))
}

struct RawStoredReceipt {
    request_sha256: String,
    code: u16,
    payload_json: String,
}

async fn load_active_receipt(
    conn: &mut PgConnection,
    params: &KeyedAttempt<'_>,
) -> Result<Option<RawStoredReceipt>, PgError> {
    let select_sql = format!(
        "SELECT request_sha256, status_code, response_body \
         FROM {} \
         WHERE principal_scope = $1 AND operation = $2 AND idempotency_key = $3 \
           AND expires_at > $4",
        params.qualified_table
    );
    let row: Option<(String, i16, SqlxJson<serde_json::Value>)> = sqlx::query_as(&select_sql)
        .bind(params.principal_scope)
        .bind(params.operation)
        .bind(params.key)
        .bind(PgTimestamptz::from_epoch_ms(params.now))
        .fetch_optional(conn)
        .await?;

    let Some((request_sha256, status_code, SqlxJson(body_val))) = row else {
        return Ok(None);
    };
    let code = u16::try_from(status_code).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "status_code",
            format!("negative persisted status_code {status_code}"),
        ))
    })?;
    let payload_json = serde_json::to_string(&body_val).map_err(PgError::ReceiptSerialization)?;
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
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, PgError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn principal_scope_and_ddl_enforce_schema_qualification_and_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let pid = PrincipalId::parse("user-42")?;
        assert_eq!(
            IdempotencyPrincipal::Authenticated(&pid).format_scope()?,
            "principal:user-42"
        );
        assert_eq!(
            IdempotencyPrincipal::SystemScope("billing-reconciler").format_scope()?,
            "system:billing-reconciler"
        );
        assert!(
            IdempotencyPrincipal::SystemScope("bad scope")
                .format_scope()
                .is_err()
        );

        let schema = PgSchema::parse("app")?;
        let ddl = idempotency_receipts_ddl(&schema)?;
        assert!(ddl.contains("\"app\".\"idempotency_receipts\""));
        assert!(ddl.contains("PRIMARY KEY (principal_scope, operation, idempotency_key)"));
        assert!(ddl.contains("TIMESTAMPTZ"));
        assert!(ddl.contains("JSONB"));

        let cfg = IdempotentTxConfig::new().with_max_attempts(0);
        assert_eq!(cfg.max_attempts(), 1);
        let cfg_hi = IdempotentTxConfig::new().with_max_attempts(999);
        assert_eq!(cfg_hi.max_attempts(), MAX_IDEMPOTENT_TX_ATTEMPTS);
        Ok(())
    }
}

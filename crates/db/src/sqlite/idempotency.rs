//! Principal-scoped SQLite transactional idempotency (`idempotency_receipts`) with `expires_at_ms`
//! indexing, TTL purging, and Rust 2024 `AsyncFnMut` [`idempotent_write_tx`] driven by
//! [`IdempotentAttemptTransition`].

use serde::{Serialize, de::DeserializeOwned};
use sqlx::SqliteConnection;
use svrkit_core::{
    Clock as _, CommitPhase, DataIntegrityError, EpochMs, IdempotencyKey, IdempotencyPrincipal,
    IdempotencyReceipt, IdempotentAttemptDecision, IdempotentAttemptTransition,
    IdempotentExecution, IdempotentTxConfig, MAX_RECEIPT_CODE, MIN_RECEIPT_CODE,
    NamespacedMigration, RequestDigest, SafeDiagnosticError, compute_receipt_expires_at,
    is_valid_receipt_code, is_valid_visible_token,
};

use crate::shared::idempotency::{
    RawStoredReceipt, project_replay, validate_persisted_receipt_code,
};
use crate::sqlite::error::SqliteError;
use crate::sqlite::pool::SqlitePoolHandle;
use crate::sqlite::tx::{SqliteTx, SqliteTxEnv as _};

/// Canonical infrastructure table name for SQLite idempotency receipts.
pub const IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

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

/// Returns the infrastructure [`NamespacedMigration`] creating `idempotency_receipts`.
#[must_use]
pub fn idempotency_migration(version: i64) -> NamespacedMigration {
    NamespacedMigration::namespaced(
        "svrkit_sqlite_idempotency",
        version,
        "svrkit_sqlite_idempotency_receipts",
        IDEMPOTENCY_RECEIPTS_DDL,
    )
}

/// Value-typed descriptor for a SQLite [`idempotent_write_tx`] execution.
#[derive(Debug, Clone, Copy)]
pub struct IdempotentTxRequest<'a, Cmd> {
    principal: IdempotencyPrincipal<'a>,
    operation: &'a str,
    idempotency_key: Option<&'a IdempotencyKey>,
    command: &'a Cmd,
    precomputed_digest: Option<&'a RequestDigest>,
    config: IdempotentTxConfig,
    correlation_id: Option<&'a str>,
}

impl<'a, Cmd> IdempotentTxRequest<'a, Cmd> {
    /// Creates an [`IdempotentTxRequest`] scoped to `principal` and `operation` with default
    /// [`IdempotentTxConfig`].
    #[must_use]
    pub fn new(principal: IdempotencyPrincipal<'a>, operation: &'a str, command: &'a Cmd) -> Self {
        Self {
            principal,
            operation,
            idempotency_key: None,
            command,
            precomputed_digest: None,
            config: IdempotentTxConfig::default(),
            correlation_id: None,
        }
    }

    #[must_use]
    pub const fn with_idempotency_key(mut self, key: Option<&'a IdempotencyKey>) -> Self {
        self.idempotency_key = key;
        self
    }

    #[must_use]
    pub const fn with_digest(mut self, digest: &'a RequestDigest) -> Self {
        self.precomputed_digest = Some(digest);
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
///   conflicts up to `request.config.clamped_max_attempts()`.
/// - NEVER blind-retries `CommitPhase::DuringCommit` `UnknownOutcome` errors.
/// - Works directly with `ApplicationError` via `?` (zero hand-written aggregate Error enums).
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
    let principal_scope = request
        .principal
        .format_scope()
        .map_err(SqliteError::from)
        .map_err(E::from)?;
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

    let owned_digest = match (request.idempotency_key, request.precomputed_digest) {
        (None, _) => None,
        (Some(_), Some(d)) => Some(d.clone()),
        (Some(_), None) => Some(
            RequestDigest::from_canonical_json(request.command)
                .map_err(SqliteError::Serialization)
                .map_err(E::from)?,
        ),
    };

    let mut transition = IdempotentAttemptTransition::new(
        request.config.clamped_max_attempts(),
        pool.clock().now_ms(),
    );

    loop {
        let mut tx = match pool
            .begin_with_context(request.principal.principal_id(), request.correlation_id)
            .await
        {
            Ok(tx) => tx,
            Err(sqlite_err) => {
                let class = sqlite_err.retry_class(CommitPhase::BeforeCommit);
                if matches!(
                    transition.on_failure(class, CommitPhase::BeforeCommit, pool.clock().now_ms()),
                    IdempotentAttemptDecision::Retry { .. }
                ) {
                    continue;
                }
                return Err(E::from(sqlite_err));
            }
        };
        let now = tx.clock().now_ms();
        let expires_at = compute_receipt_expires_at(now, request.config.ttl);

        let attempt_res: Result<IdempotentExecution<IdempotencyReceipt<T>>, E> =
            match (request.idempotency_key, owned_digest.as_ref()) {
                (None, _) => match work(&mut tx).await {
                    Ok(receipt) => validate_write_receipt_code(receipt.code)
                        .map_err(E::from)
                        .map(|_| IdempotentExecution::Executed(receipt)),
                    Err(err) => Err(err),
                },
                (Some(key), Some(digest)) => {
                    let params = KeyedAttempt {
                        principal_scope: &principal_scope,
                        operation: request.operation,
                        key: key.as_str(),
                        request_sha256: digest.as_str(),
                        now,
                        expires_at,
                    };
                    execute_with_key(&mut tx, &params, &mut work).await
                }
                (Some(_), None) => Err(E::from(SqliteError::InvalidConfig(
                    "missing request digest for keyed idempotent transaction".to_owned(),
                ))),
            };

        match attempt_res {
            Ok(outcome) => {
                if matches!(outcome, IdempotentExecution::Executed(_)) {
                    match tx.commit().await {
                        Ok(()) => return Ok(outcome),
                        Err(sqlite_err) => {
                            let class = sqlite_err.retry_class(CommitPhase::DuringCommit);
                            if sqlite_err.is_retryable_lock_conflict()
                                && matches!(
                                    transition.on_failure(
                                        class,
                                        CommitPhase::DuringCommit,
                                        pool.clock().now_ms(),
                                    ),
                                    IdempotentAttemptDecision::Retry { .. }
                                )
                            {
                                continue;
                            }
                            return Err(E::from(sqlite_err));
                        }
                    }
                }
                let _ = tx.rollback().await;
                return Ok(outcome);
            }
            Err(err) => {
                let _ = tx.rollback().await;
                let class = err.retry_class(CommitPhase::BeforeCommit);
                if matches!(
                    transition.on_failure(class, CommitPhase::BeforeCommit, pool.clock().now_ms(),),
                    IdempotentAttemptDecision::Retry { .. }
                ) {
                    continue;
                }
                return Err(err);
            }
        }
    }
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
        return replay_existing(params, existing);
    }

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
    let status_code = validate_write_receipt_code(receipt.code).map_err(E::from)?;
    let response_body = serde_json::to_string(&receipt.payload)
        .map_err(SqliteError::Serialization)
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
        return replay_existing(params, existing);
    }

    Err(E::from(SqliteError::DataIntegrity(
        DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "idempotency_key",
            "ON CONFLICT DO NOTHING occurred without visible active receipt",
        ),
    )))
}

fn validate_write_receipt_code(code: u16) -> Result<i64, SqliteError> {
    if !is_valid_receipt_code(code) {
        return Err(SqliteError::InvalidConfig(format!(
            "invalid receipt status_code {code}: expected {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
        )));
    }
    Ok(i64::from(code))
}

fn replay_existing<T, E>(
    params: &KeyedAttempt<'_>,
    existing: RawStoredReceipt,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    T: DeserializeOwned,
    E: From<SqliteError>,
{
    project_replay::<T>(params.operation, params.request_sha256, existing)
        .map_err(SqliteError::DataIntegrity)
        .map_err(E::from)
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
    let raw_code = u16::try_from(status_code).map_err(|_| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "status_code",
            format!("invalid persisted status_code {status_code}"),
        ))
    })?;
    let code = validate_persisted_receipt_code(IDEMPOTENCY_RECEIPTS_TABLE, raw_code)
        .map_err(SqliteError::DataIntegrity)?;
    Ok(Some(RawStoredReceipt {
        request_sha256,
        code,
        payload_json,
    }))
}

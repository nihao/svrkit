//! Principal-scoped PostgreSQL transactional idempotency (`"{schema}".idempotency_receipts`)
//! with Rust 2024 `AsyncFnMut` re-entrant `40001`/`40P01` retry driven by
//! [`IdempotentAttemptTransition`] and fail-closed `DuringCommit` `UnknownOutcome` protection.

use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgConnection;
use sqlx::types::Json as SqlxJson;
use svrkit_core::{
    Clock as _, CommitPhase, DataIntegrityError, EpochMs, IdempotencyKey, IdempotencyPrincipal,
    IdempotencyReceipt, IdempotentAttemptDecision, IdempotentAttemptTransition,
    IdempotentExecution, IdempotentTxConfig, MAX_RECEIPT_CODE, MIN_RECEIPT_CODE,
    NamespacedMigration, RequestDigest, RetryClass, SafeDiagnosticError,
    compute_receipt_expires_at, is_valid_receipt_code, is_valid_visible_token,
};

use crate::pg::error::PgError;
use crate::pg::pool::PgPoolHandle;
use crate::pg::schema::PgSchema;
use crate::pg::timestamp::PgTimestamptz;
use crate::pg::tx::{PgTx, PgTxEnv as _, PgTxIsolation};
use crate::shared::idempotency::{
    RawStoredReceipt, project_replay, validate_persisted_receipt_code,
};

/// Canonical infrastructure table name for idempotency receipts (always schema-qualified).
pub const IDEMPOTENCY_RECEIPTS_TABLE: &str = "idempotency_receipts";

/// Value-typed descriptor for a PostgreSQL [`idempotent_write_tx`] execution.
#[derive(Debug, Clone, Copy)]
pub struct IdempotentTxRequest<'a, Cmd> {
    schema: &'a PgSchema,
    principal: IdempotencyPrincipal<'a>,
    operation: &'a str,
    idempotency_key: Option<&'a IdempotencyKey>,
    command: &'a Cmd,
    precomputed_digest: Option<&'a RequestDigest>,
    config: IdempotentTxConfig,
    isolation: PgTxIsolation,
    correlation_id: Option<&'a str>,
}

impl<'a, Cmd> IdempotentTxRequest<'a, Cmd> {
    /// Creates an [`IdempotentTxRequest`] scoped to `principal` and `operation` with default
    /// [`IdempotentTxConfig`] and [`PgTxIsolation::ReadCommitted`].
    #[must_use]
    pub fn new(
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
            precomputed_digest: None,
            config: IdempotentTxConfig::default(),
            isolation: PgTxIsolation::ReadCommitted,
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
    pub const fn with_isolation(mut self, isolation: PgTxIsolation) -> Self {
        self.isolation = isolation;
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

/// Returns the infrastructure [`NamespacedMigration`] creating `"{schema}".idempotency_receipts`.
pub fn idempotency_migration(
    schema: &PgSchema,
    version: i64,
) -> Result<NamespacedMigration, PgError> {
    let ddl = idempotency_receipts_ddl(schema)?;
    Ok(NamespacedMigration::namespaced(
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

enum KeyedAttemptOutcome<T> {
    Resolved(IdempotentExecution<IdempotencyReceipt<T>>),
    /// `INSERT ... ON CONFLICT DO NOTHING` matched a concurrently committed row that is invisible
    /// to this transaction's snapshot (e.g. under `REPEATABLE READ` or `SERIALIZABLE`).
    /// The caller MUST roll back this transaction before inspecting a fresh snapshot or retrying.
    SnapshotConflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SnapshotConflictAction {
    /// Fresh snapshot observed the winning active receipt: project directly into replay/mismatch.
    ReplayFreshReceipt,
    /// Fresh snapshot saw no active receipt (e.g. it just expired/purged): retry with new attempt.
    RetryAttempt,
    /// Fresh snapshot still saw no active receipt and retry budget is exhausted.
    FailConflict,
}

/// Pure decision rule for resolving a PostgreSQL `ON CONFLICT DO NOTHING` where the conflicting
/// row was invisible to the write transaction's snapshot.
fn decide_snapshot_conflict(
    fresh_receipt_found: bool,
    transition: &mut IdempotentAttemptTransition,
    now: EpochMs,
) -> SnapshotConflictAction {
    if fresh_receipt_found {
        return SnapshotConflictAction::ReplayFreshReceipt;
    }
    if matches!(
        transition.on_failure(RetryClass::Transient, CommitPhase::BeforeCommit, now),
        IdempotentAttemptDecision::Retry { .. }
    ) {
        SnapshotConflictAction::RetryAttempt
    } else {
        SnapshotConflictAction::FailConflict
    }
}

/// Executes a principal-scoped idempotent write transaction using a Rust 2024 re-entrant
/// `AsyncFnMut` closure.
///
/// - Automatically retries transient pre-commit failures (including `BEGIN` pool/lock errors) and
///   retryable `40001` (`serialization_failure`), `40P01` (`deadlock_detected`), and `55P03`
///   (`lock_not_available`) conflicts up to `request.config.clamped_max_attempts()`.
/// - Safely recovers from `RepeatableRead` / `Serializable` concurrent key-collision snapshot
///   invisibility by rolling back the losing transaction and reading the committed receipt on a
///   fresh snapshot.
/// - NEVER blind-retries `CommitPhase::DuringCommit` `UnknownOutcome` errors.
/// - Works directly with `ApplicationError` via `?` (zero hand-written aggregate Error enums).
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
    let principal_scope = request
        .principal
        .format_scope()
        .map_err(PgError::from)
        .map_err(E::from)?;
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

    let owned_digest = match (request.idempotency_key, request.precomputed_digest) {
        (None, _) => None,
        (Some(_), Some(d)) => Some(d.clone()),
        (Some(_), None) => Some(
            RequestDigest::from_canonical_json(request.command)
                .map_err(PgError::Serialization)
                .map_err(E::from)?,
        ),
    };

    let table = request
        .schema
        .qualify_table(IDEMPOTENCY_RECEIPTS_TABLE)
        .map_err(PgError::from)
        .map_err(E::from)?;

    let mut transition = IdempotentAttemptTransition::new(
        request.config.clamped_max_attempts(),
        pool.clock().now_ms(),
    );

    loop {
        let mut tx = match pool
            .begin_with_isolation(
                request.isolation,
                request.principal.principal_id(),
                request.correlation_id,
            )
            .await
        {
            Ok(tx) => tx,
            Err(pg_err) => {
                let class = pg_err.retry_class(CommitPhase::BeforeCommit);
                if matches!(
                    transition.on_failure(class, CommitPhase::BeforeCommit, pool.clock().now_ms()),
                    IdempotentAttemptDecision::Retry { .. }
                ) {
                    continue;
                }
                return Err(E::from(pg_err));
            }
        };
        let now = tx.clock().now_ms();
        let expires_at = compute_receipt_expires_at(now, request.config.ttl);

        let attempt_res: Result<KeyedAttemptOutcome<T>, E> =
            match (request.idempotency_key, owned_digest.as_ref()) {
                (None, _) => match work(&mut tx).await {
                    Ok(receipt) => validate_write_receipt_code(receipt.code)
                        .map_err(E::from)
                        .map(|_| {
                            KeyedAttemptOutcome::Resolved(IdempotentExecution::Executed(receipt))
                        }),
                    Err(err) => Err(err),
                },
                (Some(key), Some(digest)) => {
                    let params = KeyedAttempt {
                        qualified_table: &table,
                        principal_scope: &principal_scope,
                        operation: request.operation,
                        key: key.as_str(),
                        request_sha256: digest.as_str(),
                        now,
                        expires_at,
                    };
                    execute_with_key(&mut tx, &params, &mut work).await
                }
                (Some(_), None) => Err(E::from(PgError::InvalidConfig(
                    "missing request digest for keyed idempotent transaction".to_owned(),
                ))),
            };

        match attempt_res {
            Ok(KeyedAttemptOutcome::Resolved(outcome)) => {
                if matches!(outcome, IdempotentExecution::Executed(_)) {
                    match tx.commit().await {
                        Ok(()) => return Ok(outcome),
                        Err(pg_err) => {
                            let class = pg_err.retry_class(CommitPhase::DuringCommit);
                            if pg_err.is_retryable_tx_conflict()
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
                            return Err(E::from(pg_err));
                        }
                    }
                }
                let _ = tx.rollback().await;
                return Ok(outcome);
            }
            Ok(KeyedAttemptOutcome::SnapshotConflict) => {
                // MUST roll back the losing transaction so none of its business writes commit.
                let _ = tx.rollback().await;
                let (Some(key), Some(digest)) = (request.idempotency_key, owned_digest.as_ref())
                else {
                    return Err(E::from(PgError::InvalidConfig(
                        "snapshot conflict without idempotency key".to_owned(),
                    )));
                };
                let fresh_now = pool.clock().now_ms();
                let fresh_params = KeyedAttempt {
                    qualified_table: &table,
                    principal_scope: &principal_scope,
                    operation: request.operation,
                    key: key.as_str(),
                    request_sha256: digest.as_str(),
                    now: fresh_now,
                    expires_at: compute_receipt_expires_at(fresh_now, request.config.ttl),
                };
                let mut read_tx = match pool.begin_read().await {
                    Ok(rtx) => rtx,
                    Err(pg_err) => {
                        let class = pg_err.retry_class(CommitPhase::BeforeCommit);
                        if matches!(
                            transition.on_failure(
                                class,
                                CommitPhase::BeforeCommit,
                                pool.clock().now_ms(),
                            ),
                            IdempotentAttemptDecision::Retry { .. }
                        ) {
                            continue;
                        }
                        return Err(E::from(pg_err));
                    }
                };
                let fresh_existing = load_active_receipt(read_tx.conn(), &fresh_params).await;
                let _ = read_tx.rollback().await;
                let fresh_existing = match fresh_existing {
                    Ok(row) => row,
                    Err(pg_err) => {
                        let class = pg_err.retry_class(CommitPhase::BeforeCommit);
                        if matches!(
                            transition.on_failure(
                                class,
                                CommitPhase::BeforeCommit,
                                pool.clock().now_ms(),
                            ),
                            IdempotentAttemptDecision::Retry { .. }
                        ) {
                            continue;
                        }
                        return Err(E::from(pg_err));
                    }
                };
                match decide_snapshot_conflict(
                    fresh_existing.is_some(),
                    &mut transition,
                    pool.clock().now_ms(),
                ) {
                    SnapshotConflictAction::ReplayFreshReceipt => {
                        if let Some(existing) = fresh_existing {
                            return replay_existing(&fresh_params, existing);
                        }
                        continue;
                    }
                    SnapshotConflictAction::RetryAttempt => continue,
                    SnapshotConflictAction::FailConflict => {
                        return Err(E::from(PgError::IdempotencyConflict));
                    }
                }
            }
            Err(err) => {
                let _ = tx.rollback().await;
                let class = err.retry_class(CommitPhase::BeforeCommit);
                if matches!(
                    transition.on_failure(class, CommitPhase::BeforeCommit, pool.clock().now_ms()),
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
    tx: &mut PgTx<'_>,
    params: &KeyedAttempt<'_>,
    work: &mut F,
) -> Result<KeyedAttemptOutcome<T>, E>
where
    T: Serialize + DeserializeOwned + Send,
    E: From<PgError>,
    F: for<'tx, 'c> AsyncFnMut(&'tx mut PgTx<'c>) -> Result<IdempotencyReceipt<T>, E>,
{
    if let Some(existing) = load_active_receipt(tx.conn(), params)
        .await
        .map_err(E::from)?
    {
        return replay_existing(params, existing).map(KeyedAttemptOutcome::Resolved);
    }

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
    let status_code = validate_write_receipt_code(receipt.code).map_err(E::from)?;
    let response_value = serde_json::to_value(&receipt.payload)
        .map_err(PgError::Serialization)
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
        return Ok(KeyedAttemptOutcome::Resolved(
            IdempotentExecution::Executed(receipt),
        ));
    }

    if let Some(existing) = load_active_receipt(tx.conn(), params)
        .await
        .map_err(E::from)?
    {
        return replay_existing(params, existing).map(KeyedAttemptOutcome::Resolved);
    }

    // Under REPEATABLE READ / SERIALIZABLE, ON CONFLICT DO NOTHING detects a concurrently
    // committed unique-index entry that is not visible in this transaction's snapshot.
    Ok(KeyedAttemptOutcome::SnapshotConflict)
}

fn validate_write_receipt_code(code: u16) -> Result<i16, PgError> {
    if !is_valid_receipt_code(code) {
        return Err(PgError::InvalidConfig(format!(
            "invalid receipt status_code {code}: expected {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
        )));
    }
    i16::try_from(code).map_err(|_| {
        PgError::InvalidConfig(format!(
            "invalid receipt status_code {code}: expected {MIN_RECEIPT_CODE}..={MAX_RECEIPT_CODE}"
        ))
    })
}

fn replay_existing<T, E>(
    params: &KeyedAttempt<'_>,
    existing: RawStoredReceipt,
) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
where
    T: DeserializeOwned,
    E: From<PgError>,
{
    project_replay::<T>(params.operation, params.request_sha256, existing)
        .map_err(PgError::DataIntegrity)
        .map_err(E::from)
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
    let raw_code = u16::try_from(status_code).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            IDEMPOTENCY_RECEIPTS_TABLE,
            "status_code",
            format!("negative persisted status_code {status_code}"),
        ))
    })?;
    let code = validate_persisted_receipt_code(IDEMPOTENCY_RECEIPTS_TABLE, raw_code)
        .map_err(PgError::DataIntegrity)?;
    let payload_json = serde_json::to_string(&body_val).map_err(PgError::Serialization)?;
    Ok(Some(RawStoredReceipt {
        request_sha256,
        code,
        payload_json,
    }))
}

#[cfg(test)]
mod tests {
    use svrkit_core::PrincipalId;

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
        Ok(())
    }

    #[test]
    fn write_receipt_code_rejects_out_of_range_values() {
        assert_eq!(validate_write_receipt_code(100).ok(), Some(100));
        assert_eq!(validate_write_receipt_code(201).ok(), Some(201));
        assert_eq!(validate_write_receipt_code(599).ok(), Some(599));
        assert!(matches!(
            validate_write_receipt_code(99),
            Err(PgError::InvalidConfig(_))
        ));
        assert!(matches!(
            validate_write_receipt_code(600),
            Err(PgError::InvalidConfig(_))
        ));
    }

    #[test]
    fn snapshot_conflict_resolution_replays_fresh_receipt_or_retries_without_data_integrity_500() {
        // Even with max_attempts == 1, a fresh snapshot observing the winning receipt resolves cleanly.
        let mut single = IdempotentAttemptTransition::new(1, EpochMs::from_millis(1_000));
        assert_eq!(
            decide_snapshot_conflict(true, &mut single, EpochMs::from_millis(1_010)),
            SnapshotConflictAction::ReplayFreshReceipt
        );
        assert_eq!(single.attempt(), 1);

        // When the fresh snapshot sees no active receipt (e.g. just expired), retry if budget remains.
        let mut multi = IdempotentAttemptTransition::new(2, EpochMs::from_millis(1_000));
        assert_eq!(
            decide_snapshot_conflict(false, &mut multi, EpochMs::from_millis(1_010)),
            SnapshotConflictAction::RetryAttempt
        );
        assert_eq!(multi.attempt(), 2);
        assert_eq!(
            decide_snapshot_conflict(false, &mut multi, EpochMs::from_millis(1_020)),
            SnapshotConflictAction::FailConflict
        );
    }
}

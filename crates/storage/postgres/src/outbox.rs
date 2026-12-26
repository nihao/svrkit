//! Transactional PostgreSQL outbox store using `FOR UPDATE SKIP LOCKED` and schema-qualified
//! SQL compatible with hardened `search_path = pg_catalog` pools.
//!
//! # Contract
//! - **Caller-owned schema**: explicitly include [`PgOutboxStore::schema_ddl`] in application
//!   migrations; no hidden DDL runs on connect.
//! - **Atomic business + outbox write**: call [`PgOutboxStore::enqueue`] inside the caller's
//!   active `&mut Transaction<'_, Postgres>`.
//! - **Multi-replica safety**: [`PgOutboxStore::claim_batch`] uses `FOR UPDATE SKIP LOCKED`
//!   over due `pending` rows and expired `leased` rows so concurrent workers never block or
//!   double-claim.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use svrkit_core::outbox::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy,
    OutboxStatus, OutboxTopic, OutboxValidationError, decide_outbox_failure, sanitize_outbox_error,
    validate_outbox_dedup_key, validate_outbox_job_id, validate_outbox_owner,
};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_runtime::AsyncOutboxStore;

use crate::pure::QualifiedTable;
use crate::retry::classify_sqlx_error;
use crate::timestamp::PgTimestamp;

/// Default PostgreSQL table name for transactional outbox jobs.
pub const OUTBOX_JOBS_TABLE: &str = "outbox_jobs";

type PgOutboxRow = (
    String,
    String,
    Option<String>,
    serde_json::Value,
    String,
    i32,
    i32,
    PgTimestamp,
    Option<PgTimestamp>,
    Option<String>,
    Option<String>,
    PgTimestamp,
    PgTimestamp,
);

/// Protocol-agnostic errors produced by PostgreSQL outbox operations.
#[derive(Debug, thiserror::Error)]
pub enum PgOutboxError {
    #[error("invalid outbox input: {0}")]
    Validation(#[from] OutboxValidationError),
    #[error("corrupt outbox job row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL outbox error: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<PgOutboxError> for svrkit_core::ApplicationError {
    fn from(err: PgOutboxError) -> Self {
        use svrkit_core::ErrorKind;
        match err {
            PgOutboxError::Validation(err) => {
                Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
                    .with_detail(err.to_string())
            }
            PgOutboxError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgOutboxError::Database(raw) => match classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgOutboxError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgOutboxError::Database(raw))
                }
            },
        }
    }
}

impl ClassifyRetry for PgOutboxError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Validation(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Database(err) => classify_sqlx_error(err),
        }
    }
}

/// Failure metadata passed to [`PgOutboxStore::fail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgOutboxFailure<'a> {
    pub reason: &'a str,
    pub retry_class: RetryClass,
    pub policy: OutboxRetryPolicy,
}

/// Schema-qualified PostgreSQL outbox store operating within caller transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgOutboxStore {
    table: QualifiedTable,
}

impl PgOutboxStore {
    /// Constructs an outbox store backed by `{schema}.{table}` (validated by [`QualifiedTable`]).
    #[must_use]
    pub const fn new(table: QualifiedTable) -> Self {
        Self { table }
    }

    /// Returns the validated qualified table reference.
    #[must_use]
    pub const fn table(&self) -> &QualifiedTable {
        &self.table
    }

    fn quoted_table(&self) -> String {
        format!("\"{}\".\"{}\"", self.table.schema(), self.table.table())
    }

    /// Generates explicit schema-qualified DDL for the outbox table and indexes.
    #[must_use]
    pub fn schema_ddl(&self) -> String {
        let q = self.quoted_table();
        let schema = self.table.schema();
        let tbl = self.table.table();
        format!(
            "\
CREATE TABLE IF NOT EXISTS {q} (
    job_id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    dedup_key TEXT,
    payload JSONB NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts > 0),
    available_at TIMESTAMPTZ NOT NULL,
    lease_until TIMESTAMPTZ,
    lease_owner TEXT,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS \"idx_{schema}_{tbl}_topic_dedup\"
    ON {q} (topic, dedup_key)
    WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS \"idx_{schema}_{tbl}_due\"
    ON {q} (status, available_at, lease_until);"
        )
    }

    /// Enqueues a new outbox job inside `tx`, deduplicating on `(topic, dedup_key)` when set.
    pub async fn enqueue(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
        spec: &OutboxJobSpec,
        now: EpochMs,
    ) -> Result<OutboxEnqueueOutcome, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        if let Some(ref key) = spec.dedup_key {
            validate_outbox_dedup_key(key)?;
        }
        let q = self.quoted_table();
        let max_attempts = i32::try_from(spec.max_attempts.max(1)).unwrap_or(i32::MAX);
        let available_at = PgTimestamp::new(spec.available_at.to_micros());
        let now_ts = PgTimestamp::new(now.to_micros());

        if let Some(ref dedup_key) = spec.dedup_key {
            let sql = format!(
                "INSERT INTO {q} (
                    job_id, topic, dedup_key, payload, status, attempts, max_attempts,
                    available_at, lease_until, lease_owner, last_error, created_at, updated_at
                 ) VALUES ($1, $2, $3, $4, 'pending', 0, $5, $6, NULL, NULL, NULL, $7, $7)
                 ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING"
            );
            let res = sqlx::query(&sql)
                .bind(job_id)
                .bind(spec.topic.as_str())
                .bind(dedup_key)
                .bind(sqlx::types::Json(&spec.payload))
                .bind(max_attempts)
                .bind(available_at)
                .bind(now_ts)
                .execute(&mut **tx)
                .await?;
            if res.rows_affected() == 0 {
                let lookup_sql =
                    format!("SELECT job_id FROM {q} WHERE topic = $1 AND dedup_key = $2");
                let existing: Option<String> = sqlx::query_scalar(&lookup_sql)
                    .bind(spec.topic.as_str())
                    .bind(dedup_key)
                    .fetch_optional(&mut **tx)
                    .await?;
                if let Some(existing_job_id) = existing {
                    return Ok(OutboxEnqueueOutcome::Deduplicated { existing_job_id });
                }
                return Err(PgOutboxError::Corrupt(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "dedup_key",
                    "deduplicated outbox insert skipped without matching existing row",
                )));
            }
            return Ok(OutboxEnqueueOutcome::Enqueued);
        }

        let sql = format!(
            "INSERT INTO {q} (
                job_id, topic, dedup_key, payload, status, attempts, max_attempts,
                available_at, lease_until, lease_owner, last_error, created_at, updated_at
             ) VALUES ($1, $2, NULL, $3, 'pending', 0, $4, $5, NULL, NULL, NULL, $6, $6)"
        );
        sqlx::query(&sql)
            .bind(job_id)
            .bind(spec.topic.as_str())
            .bind(sqlx::types::Json(&spec.payload))
            .bind(max_attempts)
            .bind(available_at)
            .bind(now_ts)
            .execute(&mut **tx)
            .await?;
        Ok(OutboxEnqueueOutcome::Enqueued)
    }

    /// Claims up to `limit` due `pending` or expired-lease `leased` jobs using
    /// `FOR UPDATE SKIP LOCKED`.
    pub async fn claim_batch(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, PgOutboxError> {
        validate_outbox_owner(owner)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let q = self.quoted_table();
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let now_ts = PgTimestamp::new(now.to_micros());
        let lease_until_ts =
            PgTimestamp::new(now.saturating_add_duration(lease_duration).to_micros());

        let sql = format!(
            "WITH due AS (
                SELECT job_id FROM {q}
                WHERE (status = 'pending' AND available_at <= $1)
                   OR (status = 'leased' AND lease_until IS NOT NULL AND lease_until <= $1)
                ORDER BY available_at ASC, job_id ASC
                FOR UPDATE SKIP LOCKED
                LIMIT $2
             )
             UPDATE {q} AS t
             SET status = 'leased',
                 attempts = t.attempts + 1,
                 lease_owner = $3,
                 lease_until = $4,
                 updated_at = $1
             FROM due
             WHERE t.job_id = due.job_id
             RETURNING t.job_id, t.topic, t.dedup_key, t.payload, t.status,
                       t.attempts, t.max_attempts, t.available_at, t.lease_until,
                       t.lease_owner, t.last_error, t.created_at, t.updated_at"
        );

        let rows: Vec<PgOutboxRow> = sqlx::query_as(&sql)
            .bind(now_ts)
            .bind(limit_i64)
            .bind(owner)
            .bind(lease_until_ts)
            .fetch_all(&mut **tx)
            .await?;

        rows.into_iter().map(decode_pg_outbox_row).collect()
    }

    /// Extends an active lease held by `owner`.
    pub async fn renew_lease(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let q = self.quoted_table();
        let lease_until_ts =
            PgTimestamp::new(now.saturating_add_duration(lease_duration).to_micros());
        let now_ts = PgTimestamp::new(now.to_micros());
        let sql = format!(
            "UPDATE {q}
             SET lease_until = $1, updated_at = $2
             WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4"
        );
        let res = sqlx::query(&sql)
            .bind(lease_until_ts)
            .bind(now_ts)
            .bind(job_id)
            .bind(owner)
            .execute(&mut **tx)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Marks a leased job completed if still owned by `owner`.
    pub async fn ack(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
        owner: &str,
        now: EpochMs,
    ) -> Result<bool, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let q = self.quoted_table();
        let now_ts = PgTimestamp::new(now.to_micros());
        let sql = format!(
            "UPDATE {q}
             SET status = 'completed',
                 lease_owner = NULL,
                 lease_until = NULL,
                 updated_at = $1
             WHERE job_id = $2 AND status = 'leased' AND lease_owner = $3"
        );
        let res = sqlx::query(&sql)
            .bind(now_ts)
            .bind(job_id)
            .bind(owner)
            .execute(&mut **tx)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Records a dispatch failure and applies [`decide_outbox_failure`].
    pub async fn fail(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
        owner: &str,
        failure: PgOutboxFailure<'_>,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let q = self.quoted_table();
        let select_sql = format!(
            "SELECT attempts, max_attempts FROM {q}
             WHERE job_id = $1 AND status = 'leased' AND lease_owner = $2
             FOR UPDATE"
        );
        let row: Option<(i32, i32)> = sqlx::query_as(&select_sql)
            .bind(job_id)
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?;
        let Some((attempts_i32, max_attempts_i32)) = row else {
            return Ok(OutboxFailureAction::DeadLetter);
        };
        let attempts = u32::try_from(attempts_i32).map_err(|_| {
            PgOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "attempts",
                "negative attempts column",
            ))
        })?;
        let max_attempts = u32::try_from(max_attempts_i32)
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| {
                PgOutboxError::Corrupt(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "max_attempts",
                    "non-positive max_attempts column",
                ))
            })?;

        let action = decide_outbox_failure(
            job_id,
            attempts,
            max_attempts,
            now,
            failure.retry_class,
            failure.policy,
        );
        let safe_reason = sanitize_outbox_error(failure.reason);
        let now_ts = PgTimestamp::new(now.to_micros());

        match action {
            OutboxFailureAction::RetryAt(next_at) => {
                let update_sql = format!(
                    "UPDATE {q}
                     SET status = 'pending',
                         available_at = $1,
                         lease_owner = NULL,
                         lease_until = NULL,
                         last_error = $2,
                         updated_at = $3
                     WHERE job_id = $4 AND status = 'leased' AND lease_owner = $5"
                );
                sqlx::query(&update_sql)
                    .bind(PgTimestamp::new(next_at.to_micros()))
                    .bind(safe_reason)
                    .bind(now_ts)
                    .bind(job_id)
                    .bind(owner)
                    .execute(&mut **tx)
                    .await?;
            }
            OutboxFailureAction::DeadLetter => {
                let update_sql = format!(
                    "UPDATE {q}
                     SET status = 'dead_lettered',
                         lease_owner = NULL,
                         lease_until = NULL,
                         last_error = $1,
                         updated_at = $2
                     WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4"
                );
                sqlx::query(&update_sql)
                    .bind(safe_reason)
                    .bind(now_ts)
                    .bind(job_id)
                    .bind(owner)
                    .execute(&mut **tx)
                    .await?;
            }
        }
        Ok(action)
    }

    /// Requeues a dead-lettered job for fresh delivery (resets `attempts` to `0`).
    pub async fn requeue_dead_letter(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
        now: EpochMs,
    ) -> Result<bool, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        let q = self.quoted_table();
        let now_ts = PgTimestamp::new(now.to_micros());
        let sql = format!(
            "UPDATE {q}
             SET status = 'pending',
                 attempts = 0,
                 available_at = $1,
                 lease_owner = NULL,
                 lease_until = NULL,
                 updated_at = $1
             WHERE job_id = $2 AND status = 'dead_lettered'"
        );
        let res = sqlx::query(&sql)
            .bind(now_ts)
            .bind(job_id)
            .execute(&mut **tx)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Deletes completed jobs updated before `cutoff` and returns the deleted row count.
    pub async fn purge_completed_before(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        cutoff: EpochMs,
    ) -> Result<u64, PgOutboxError> {
        let q = self.quoted_table();
        let sql = format!("DELETE FROM {q} WHERE status = 'completed' AND updated_at < $1");
        let res = sqlx::query(&sql)
            .bind(PgTimestamp::new(cutoff.to_micros()))
            .execute(&mut **tx)
            .await?;
        Ok(res.rows_affected())
    }

    /// Loads a single outbox job by ID.
    pub async fn load_job(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        job_id: &str,
    ) -> Result<Option<OutboxJob>, PgOutboxError> {
        validate_outbox_job_id(job_id)?;
        let q = self.quoted_table();
        let sql = format!(
            "SELECT job_id, topic, dedup_key, payload, status, attempts, max_attempts,
                    available_at, lease_until, lease_owner, last_error, created_at, updated_at
             FROM {q} WHERE job_id = $1"
        );
        let row: Option<PgOutboxRow> = sqlx::query_as(&sql)
            .bind(job_id)
            .fetch_optional(&mut **tx)
            .await?;
        row.map(decode_pg_outbox_row).transpose()
    }
}

fn decode_pg_outbox_row(row: PgOutboxRow) -> Result<OutboxJob, PgOutboxError> {
    let (
        id,
        topic_raw,
        dedup_key,
        payload,
        status_raw,
        attempts_raw,
        max_attempts_raw,
        available_at,
        lease_until,
        lease_owner,
        last_error,
        created_at,
        updated_at,
    ) = row;

    let topic = OutboxTopic::parse(&topic_raw).map_err(|_| {
        PgOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "topic",
            "invalid outbox topic in PostgreSQL row",
        ))
    })?;
    let status = OutboxStatus::parse(&status_raw).ok_or_else(|| {
        PgOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "status",
            "unrecognized outbox status in PostgreSQL row",
        ))
    })?;
    let attempts = u32::try_from(attempts_raw).map_err(|_| {
        PgOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "attempts",
            "negative attempts in PostgreSQL row",
        ))
    })?;
    let max_attempts = u32::try_from(max_attempts_raw)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            PgOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "max_attempts",
                "non-positive max_attempts in PostgreSQL row",
            ))
        })?;

    Ok(OutboxJob {
        id,
        topic,
        dedup_key,
        payload,
        status,
        attempts,
        max_attempts,
        available_at: EpochMs::from_micros_trunc(available_at.into_inner()),
        lease_until: lease_until.map(|ts| EpochMs::from_micros_trunc(ts.into_inner())),
        lease_owner,
        last_error,
        created_at: EpochMs::from_micros_trunc(created_at.into_inner()),
        updated_at: EpochMs::from_micros_trunc(updated_at.into_inner()),
    })
}

/// Pool-backed async adapter implementing [`svrkit_runtime::AsyncOutboxStore`] for
/// [`svrkit_runtime::OutboxWorker`].
#[derive(Debug, Clone)]
pub struct PgPoolOutboxStore {
    pool: PgPool,
    store: PgOutboxStore,
}

impl PgPoolOutboxStore {
    #[must_use]
    pub const fn new(pool: PgPool, store: PgOutboxStore) -> Self {
        Self { pool, store }
    }
}

impl AsyncOutboxStore for PgPoolOutboxStore {
    type Error = PgOutboxError;

    async fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, Self::Error> {
        let mut tx = self.pool.begin().await?;
        let jobs = self
            .store
            .claim_batch(&mut tx, owner, limit, lease_duration, now)
            .await?;
        tx.commit().await?;
        Ok(jobs)
    }

    async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
        let mut tx = self.pool.begin().await?;
        let acked = self.store.ack(&mut tx, job_id, owner, now).await?;
        tx.commit().await?;
        Ok(acked)
    }

    async fn fail(
        &self,
        job_id: &str,
        owner: &str,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, Self::Error> {
        let mut tx = self.pool.begin().await?;
        let action = self
            .store
            .fail(
                &mut tx,
                job_id,
                owner,
                PgOutboxFailure {
                    reason,
                    retry_class,
                    policy,
                },
                now,
            )
            .await?;
        tx.commit().await?;
        Ok(action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_ddl_is_schema_qualified_and_includes_dedup_and_due_indexes() {
        let table = QualifiedTable::new("app", OUTBOX_JOBS_TABLE).expect("table");
        let store = PgOutboxStore::new(table);
        let ddl = store.schema_ddl();
        assert!(ddl.contains("\"app\".\"outbox_jobs\""));
        assert!(ddl.contains("WHERE dedup_key IS NOT NULL"));
        assert!(ddl.contains("idx_app_outbox_jobs_due"));
    }
}

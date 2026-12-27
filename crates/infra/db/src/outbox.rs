//! Unified transactional outbox store across SQLite and PostgreSQL.
//!
//! - Uses a single portable schema (`TEXT` + `BIGINT` `*_ms` timestamps) identical on SQLite and
//!   PostgreSQL.
//! - Uses `ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING` on both engines.
//! - Uses PostgreSQL `FOR UPDATE SKIP LOCKED` CTE in [`DbOutboxStore::claim_batch`] on PostgreSQL
//!   and `BEGIN IMMEDIATE` serialized claiming on SQLite.

use std::time::Duration;

use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact,
};
use svrkit_runtime::outbox::{
    OutboxEnqueueOutcome, OutboxFailure, OutboxFailureAction, OutboxJob, OutboxJobSpec,
    OutboxRetryPolicy, OutboxStatus, OutboxStore, OutboxTopic, OutboxValidationError,
    decide_outbox_failure, sanitize_outbox_error, validate_outbox_dedup_key,
    validate_outbox_job_id, validate_outbox_owner,
};

use crate::db::{Db, DbTx};
use crate::error::DbError;
use crate::migrations::Migration;
use crate::types::{DbRow, query};

/// Canonical table name storing transactional outbox jobs.
pub const OUTBOX_JOBS_TABLE: &str = "outbox_jobs";

/// Portable DDL for `outbox_jobs` compatible with both SQLite and PostgreSQL.
pub const OUTBOX_JOBS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS outbox_jobs (
    job_id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    dedup_key TEXT,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts BIGINT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts BIGINT NOT NULL CHECK (max_attempts > 0),
    available_at_ms BIGINT NOT NULL,
    lease_until_ms BIGINT,
    lease_owner TEXT,
    last_error TEXT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup
    ON outbox_jobs (topic, dedup_key)
    WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_outbox_jobs_due
    ON outbox_jobs (status, available_at_ms, lease_until_ms);";

/// Constructs an explicit [`Migration`] creating `outbox_jobs` at `version`.
#[must_use]
pub const fn outbox_jobs_migration(version: i64) -> Migration {
    DbOutboxStore::new().migration(version)
}

/// Protocol-agnostic error returned by transactional outbox operations.
#[derive(Debug, thiserror::Error)]
pub enum DbOutboxError {
    #[error("invalid outbox input: {0}")]
    Validation(#[from] OutboxValidationError),
    #[error("corrupt outbox job row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("database outbox error: {0}")]
    Db(#[from] DbError),
}

impl From<DbOutboxError> for ApplicationError {
    fn from(err: DbOutboxError) -> Self {
        match err {
            DbOutboxError::Validation(err) => {
                Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
                    .with_detail(err.to_string())
            }
            DbOutboxError::Corrupt(fact) => Self::corrupt_fact(fact),
            DbOutboxError::Db(err) => Self::from(err),
        }
    }
}

impl ClassifyRetry for DbOutboxError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Validation(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Db(err) => err.retry_class(),
        }
    }
}

/// Transactional outbox store operating within a caller-owned `&mut DbTx<'_>` so business writes
/// and outbox enqueues commit atomically across SQLite and PostgreSQL.
#[derive(Debug, Clone, Copy, Default)]
pub struct DbOutboxStore;

impl DbOutboxStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        OUTBOX_JOBS_DDL
    }

    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_outbox_jobs", OUTBOX_JOBS_DDL)
    }

    /// Enqueues a new outbox job inside `tx`, deduplicating on `(topic, dedup_key)` when set.
    pub async fn enqueue(
        tx: &mut DbTx<'_>,
        job_id: &str,
        spec: &OutboxJobSpec,
        now: EpochMs,
    ) -> Result<OutboxEnqueueOutcome, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        if let Some(key) = spec.dedup_key() {
            validate_outbox_dedup_key(key)?;
        }
        let payload_json = serde_json::to_string(spec.payload()).map_err(|_| {
            DbOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "payload_json",
                "failed to serialize outbox payload JSON",
            ))
        })?;
        let max_attempts = i64::from(spec.max_attempts().max(1));

        if let Some(dedup_key) = spec.dedup_key() {
            let res = query(
                "INSERT INTO outbox_jobs (
                    job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                    available_at_ms, lease_until_ms, lease_owner, last_error,
                    created_at_ms, updated_at_ms
                 ) VALUES ($1, $2, $3, $4, 'pending', 0, $5, $6, NULL, NULL, NULL, $7, $7)
                 ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING",
            )
            .bind(job_id)
            .bind(spec.topic().as_str())
            .bind(dedup_key)
            .bind(payload_json)
            .bind(max_attempts)
            .bind(spec.available_at())
            .bind(now)
            .execute(tx)
            .await?;

            if res.rows_affected() == 0 {
                let existing: Option<String> =
                    query("SELECT job_id FROM outbox_jobs WHERE topic = $1 AND dedup_key = $2")
                        .bind(spec.topic().as_str())
                        .bind(dedup_key)
                        .fetch_optional_scalar(tx)
                        .await?;
                if let Some(existing_job_id) = existing {
                    return Ok(OutboxEnqueueOutcome::Deduplicated { existing_job_id });
                }
                return Err(DbOutboxError::Corrupt(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "dedup_key",
                    "deduplicated outbox insert skipped without matching existing row",
                )));
            }
            return Ok(OutboxEnqueueOutcome::Enqueued);
        }

        query(
            "INSERT INTO outbox_jobs (
                job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                available_at_ms, lease_until_ms, lease_owner, last_error,
                created_at_ms, updated_at_ms
             ) VALUES ($1, $2, NULL, $3, 'pending', 0, $4, $5, NULL, NULL, NULL, $6, $6)",
        )
        .bind(job_id)
        .bind(spec.topic().as_str())
        .bind(payload_json)
        .bind(max_attempts)
        .bind(spec.available_at())
        .bind(now)
        .execute(tx)
        .await?;
        Ok(OutboxEnqueueOutcome::Enqueued)
    }

    /// Claims up to `limit` due `pending` or expired-lease `leased` jobs for `owner`.
    pub async fn claim_batch(
        tx: &mut DbTx<'_>,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, DbOutboxError> {
        validate_outbox_owner(owner)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let lease_until = now.saturating_add_duration(lease_duration);

        #[cfg(feature = "postgres")]
        if tx.backend() == crate::backend::DbBackend::Postgres {
            let rows = query(
                "WITH due AS (
                    SELECT job_id FROM outbox_jobs
                    WHERE (status = 'pending' AND available_at_ms <= $1)
                       OR (status = 'leased' AND lease_until_ms IS NOT NULL AND lease_until_ms <= $1)
                    ORDER BY available_at_ms ASC, job_id ASC
                    FOR UPDATE SKIP LOCKED
                    LIMIT $2
                 )
                 UPDATE outbox_jobs AS t
                 SET status = 'leased',
                     attempts = t.attempts + 1,
                     lease_owner = $3,
                     lease_until_ms = $4,
                     updated_at_ms = $1
                 FROM due
                 WHERE t.job_id = due.job_id
                 RETURNING t.job_id, t.topic, t.dedup_key, t.payload_json, t.status,
                           t.attempts, t.max_attempts, t.available_at_ms, t.lease_until_ms,
                           t.lease_owner, t.last_error, t.created_at_ms, t.updated_at_ms",
            )
            .bind(now)
            .bind(limit_i64)
            .bind(owner)
            .bind(lease_until)
            .fetch_all(tx)
            .await?;

            return rows.iter().map(decode_outbox_row).collect();
        }

        let rows = query(
            "UPDATE outbox_jobs
             SET status = 'leased',
                 attempts = attempts + 1,
                 lease_owner = $1,
                 lease_until_ms = $2,
                 updated_at_ms = $3
             WHERE job_id IN (
                 SELECT job_id FROM outbox_jobs
                 WHERE (status = 'pending' AND available_at_ms <= $3)
                    OR (status = 'leased' AND lease_until_ms IS NOT NULL AND lease_until_ms <= $3)
                 ORDER BY available_at_ms ASC, job_id ASC
                 LIMIT $4
             )
             RETURNING job_id, topic, dedup_key, payload_json, status,
                       attempts, max_attempts, available_at_ms, lease_until_ms,
                       lease_owner, last_error, created_at_ms, updated_at_ms",
        )
        .bind(owner)
        .bind(lease_until)
        .bind(now)
        .bind(limit_i64)
        .fetch_all(tx)
        .await?;

        let mut claimed: Vec<OutboxJob> = rows
            .iter()
            .map(decode_outbox_row)
            .collect::<Result<_, _>>()?;
        claimed.sort_by(|a, b| {
            a.available_at
                .cmp(&b.available_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(claimed)
    }

    /// Extends an active lease held by `owner`.
    pub async fn renew_lease(
        tx: &mut DbTx<'_>,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let lease_until = now.saturating_add_duration(lease_duration);
        let res = query(
            "UPDATE outbox_jobs
             SET lease_until_ms = $1, updated_at_ms = $2
             WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4",
        )
        .bind(lease_until)
        .bind(now)
        .bind(job_id)
        .bind(owner)
        .execute(tx)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Marks a leased job completed if still owned by `owner`.
    pub async fn ack(
        tx: &mut DbTx<'_>,
        job_id: &str,
        owner: &str,
        now: EpochMs,
    ) -> Result<bool, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let res = query(
            "UPDATE outbox_jobs
             SET status = 'completed',
                 lease_owner = NULL,
                 lease_until_ms = NULL,
                 updated_at_ms = $1
             WHERE job_id = $2 AND status = 'leased' AND lease_owner = $3",
        )
        .bind(now)
        .bind(job_id)
        .bind(owner)
        .execute(tx)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Records a dispatch failure and applies [`decide_outbox_failure`].
    pub async fn fail(
        tx: &mut DbTx<'_>,
        job_id: &str,
        owner: &str,
        failure: OutboxFailure<'_>,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;

        let row = query(
            "SELECT attempts, max_attempts FROM outbox_jobs
             WHERE job_id = $1 AND status = 'leased' AND lease_owner = $2",
        )
        .bind(job_id)
        .bind(owner)
        .fetch_optional(tx)
        .await?;

        let Some(row) = row else {
            return Ok(OutboxFailureAction::LeaseLost);
        };
        let attempts_raw: i64 = row.try_get("attempts")?;
        let max_attempts_raw: i64 = row.try_get("max_attempts")?;
        let attempts = u32::try_from(attempts_raw).map_err(|_| {
            DbOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "attempts",
                "attempts out of u32 range",
            ))
        })?;
        let max_attempts = u32::try_from(max_attempts_raw)
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| {
                DbOutboxError::Corrupt(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "max_attempts",
                    "non-positive or overflowing max_attempts",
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

        match action {
            OutboxFailureAction::RetryAt(next_at) => {
                query(
                    "UPDATE outbox_jobs
                     SET status = 'pending',
                         available_at_ms = $1,
                         lease_owner = NULL,
                         lease_until_ms = NULL,
                         last_error = $2,
                         updated_at_ms = $3
                     WHERE job_id = $4 AND status = 'leased' AND lease_owner = $5",
                )
                .bind(next_at)
                .bind(safe_reason)
                .bind(now)
                .bind(job_id)
                .bind(owner)
                .execute(tx)
                .await?;
            }
            OutboxFailureAction::DeadLetter => {
                query(
                    "UPDATE outbox_jobs
                     SET status = 'dead_lettered',
                         lease_owner = NULL,
                         lease_until_ms = NULL,
                         last_error = $1,
                         updated_at_ms = $2
                     WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4",
                )
                .bind(safe_reason)
                .bind(now)
                .bind(job_id)
                .bind(owner)
                .execute(tx)
                .await?;
            }
            OutboxFailureAction::LeaseLost => {}
        }
        Ok(action)
    }

    /// Requeues a dead-lettered job for fresh delivery (`attempts` reset to `0`).
    pub async fn requeue_dead_letter(
        tx: &mut DbTx<'_>,
        job_id: &str,
        now: EpochMs,
    ) -> Result<bool, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        let res = query(
            "UPDATE outbox_jobs
             SET status = 'pending',
                 attempts = 0,
                 available_at_ms = $1,
                 lease_owner = NULL,
                 lease_until_ms = NULL,
                 updated_at_ms = $1
             WHERE job_id = $2 AND status = 'dead_lettered'",
        )
        .bind(now)
        .bind(job_id)
        .execute(tx)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    /// Deletes completed jobs updated before `cutoff` and returns the deleted row count.
    pub async fn purge_completed_before(
        tx: &mut DbTx<'_>,
        cutoff: EpochMs,
    ) -> Result<u64, DbOutboxError> {
        let res =
            query("DELETE FROM outbox_jobs WHERE status = 'completed' AND updated_at_ms < $1")
                .bind(cutoff)
                .execute(tx)
                .await?;
        Ok(res.rows_affected())
    }

    /// Loads a single outbox job by ID.
    pub async fn load_job(
        tx: &mut DbTx<'_>,
        job_id: &str,
    ) -> Result<Option<OutboxJob>, DbOutboxError> {
        validate_outbox_job_id(job_id)?;
        let row = query(
            "SELECT job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                    available_at_ms, lease_until_ms, lease_owner, last_error,
                    created_at_ms, updated_at_ms
             FROM outbox_jobs WHERE job_id = $1",
        )
        .bind(job_id)
        .fetch_optional(tx)
        .await?;
        row.as_ref().map(decode_outbox_row).transpose()
    }
}

fn decode_outbox_row(row: &DbRow) -> Result<OutboxJob, DbOutboxError> {
    let id: String = row.try_get("job_id")?;
    let topic_raw: String = row.try_get("topic")?;
    let dedup_key: Option<String> = row.try_get("dedup_key")?;
    let payload: serde_json::Value = row.try_get_json(OUTBOX_JOBS_TABLE, "payload_json")?;
    let status_raw: String = row.try_get("status")?;
    let attempts_raw: i64 = row.try_get("attempts")?;
    let max_attempts_raw: i64 = row.try_get("max_attempts")?;
    let available_at: EpochMs = row.try_get("available_at_ms")?;
    let lease_until: Option<EpochMs> = row.try_get("lease_until_ms")?;
    let lease_owner: Option<String> = row.try_get("lease_owner")?;
    let last_error: Option<String> = row.try_get("last_error")?;
    let created_at: EpochMs = row.try_get("created_at_ms")?;
    let updated_at: EpochMs = row.try_get("updated_at_ms")?;

    let topic = OutboxTopic::parse(&topic_raw).map_err(|_| {
        DbOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "topic",
            "invalid outbox topic",
        ))
    })?;
    let status = OutboxStatus::parse(&status_raw).ok_or_else(|| {
        DbOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "status",
            "unrecognized outbox status",
        ))
    })?;
    let attempts = u32::try_from(attempts_raw).map_err(|_| {
        DbOutboxError::Corrupt(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "attempts",
            "negative or overflowing attempts",
        ))
    })?;
    let max_attempts = u32::try_from(max_attempts_raw)
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| {
            DbOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "max_attempts",
                "non-positive or overflowing max_attempts",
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
        available_at,
        lease_until,
        lease_owner,
        last_error,
        created_at,
        updated_at,
    })
}

/// Pool-backed adapter implementing [`svrkit_runtime::OutboxStore`] for
/// [`svrkit_runtime::OutboxWorker`] across both SQLite and PostgreSQL.
#[derive(Debug, Clone)]
pub struct DbOutboxPoolStore {
    db: Db,
}

impl DbOutboxPoolStore {
    #[must_use]
    pub const fn new(db: Db) -> Self {
        Self { db }
    }
}

impl OutboxStore for DbOutboxPoolStore {
    type Error = DbOutboxError;

    async fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, Self::Error> {
        let mut tx = self.db.begin().await?;
        let jobs = DbOutboxStore::claim_batch(&mut tx, owner, limit, lease_duration, now).await?;
        tx.commit().await?;
        Ok(jobs)
    }

    async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
        let mut tx = self.db.begin().await?;
        let acked = DbOutboxStore::ack(&mut tx, job_id, owner, now).await?;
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
        let mut tx = self.db.begin().await?;
        let action = DbOutboxStore::fail(
            &mut tx,
            job_id,
            owner,
            OutboxFailure {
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

    async fn renew_lease(
        &self,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, Self::Error> {
        let mut tx = self.db.begin().await?;
        let renewed =
            DbOutboxStore::renew_lease(&mut tx, job_id, owner, lease_duration, now).await?;
        tx.commit().await?;
        Ok(renewed)
    }
}

//! Lightweight SQLite transactional outbox (`outbox_jobs`) with dual partial indexes,
//! `BEGIN IMMEDIATE` serialized claiming, lease-ownership-verified `renew_lease` heartbeats,
//! and blanket [`SqliteOutboxTxExt`] over [`SqliteTxEnv`].

use std::time::Duration;

use crate::sqlite::{SqliteError, SqlitePoolHandle, SqliteTxEnv, decode_checked_int};
use svrkit_core::{DataIntegrityError, EpochMs, NamespacedMigration, RetryClass};
use uuid::Uuid;

use crate::shared::outbox::model::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy,
    OutboxStatus, OutboxTopic, decide_outbox_failure, sanitize_outbox_error,
    validate_outbox_dedup_key, validate_outbox_job_id, validate_outbox_owner,
};
use crate::shared::outbox::typed::{TypedOutboxError, TypedOutboxJob};
use crate::shared::outbox::worker::OutboxStore;

/// Canonical infrastructure table name for SQLite transactional outbox jobs.
pub const OUTBOX_JOBS_TABLE: &str = "outbox_jobs";

fn map_typed_outbox_err(err: TypedOutboxError) -> SqliteError {
    match err {
        TypedOutboxError::Validation(v) => SqliteError::OutboxValidation(v),
        TypedOutboxError::EncodeJson(j) => SqliteError::Serialization(j),
        TypedOutboxError::DecodeJson(j) => SqliteError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "payload_json",
            j.to_string(),
        )),
        TypedOutboxError::TopicMismatch { .. } => SqliteError::InvalidConfig(err.to_string()),
    }
}

fn decode_positive_max_attempts(raw: i64) -> Result<u32, SqliteError> {
    let val: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "max_attempts", raw)?;
    if val == 0 {
        return Err(SqliteError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "max_attempts",
            "non-positive persisted max_attempts",
        )));
    }
    Ok(val)
}

/// DDL creating SQLite `outbox_jobs` with `CHECK` constraints, optional deduplication unique
/// index, and dual partial indexes for pending and leased jobs.
pub const OUTBOX_JOBS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS outbox_jobs (\
    job_id TEXT PRIMARY KEY, \
    topic TEXT NOT NULL, \
    dedup_key TEXT, \
    payload_json TEXT NOT NULL, \
    status TEXT NOT NULL CHECK (status IN ('pending', 'leased', 'succeeded', 'dead_letter')), \
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0), \
    max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1), \
    lease_owner TEXT, \
    lease_expires_at_ms INTEGER, \
    available_at_ms INTEGER NOT NULL, \
    last_error TEXT, \
    created_at_ms INTEGER NOT NULL, \
    updated_at_ms INTEGER NOT NULL\
);\n\
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup \
    ON outbox_jobs (topic, dedup_key) \
    WHERE dedup_key IS NOT NULL;\n\
CREATE INDEX IF NOT EXISTS idx_outbox_jobs_pending \
    ON outbox_jobs (available_at_ms ASC, created_at_ms ASC, job_id ASC) \
    WHERE status = 'pending';\n\
CREATE INDEX IF NOT EXISTS idx_outbox_jobs_leased \
    ON outbox_jobs (lease_expires_at_ms ASC) \
    WHERE status = 'leased';";

/// Returns the infrastructure [`NamespacedMigration`] creating `outbox_jobs`.
#[must_use]
pub fn outbox_migration(version: i64) -> NamespacedMigration {
    NamespacedMigration::namespaced(
        "svrkit_outbox",
        version,
        "svrkit_sqlite_outbox_jobs",
        OUTBOX_JOBS_DDL,
    )
}

/// Blanket SQLite extension trait adding `tx.outbox()` to every [`SqliteTxEnv`] implementation
/// so domain writes and outbox job enqueues commit atomically in the same ACID transaction.
pub trait SqliteOutboxTxExt: SqliteTxEnv {
    /// Returns a transaction-scoped outbox repository borrowing this transaction environment.
    fn outbox(&mut self) -> SqliteOutboxRepo<'_, Self> {
        SqliteOutboxRepo { env: self }
    }
}

impl<T: SqliteTxEnv + ?Sized> SqliteOutboxTxExt for T {}

/// Transaction-scoped SQLite outbox repository created via [`SqliteOutboxTxExt::outbox`].
pub struct SqliteOutboxRepo<'a, E: SqliteTxEnv + ?Sized> {
    env: &'a mut E,
}

type OutboxRow = (
    String,
    String,
    Option<String>,
    String,
    String,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
    i64,
    i64,
);

impl<E: SqliteTxEnv + ?Sized> SqliteOutboxRepo<'_, E> {
    /// Enqueues a strongly-typed [`TypedOutboxJob`] due immediately at the transaction clock's
    /// current time, returning `(effective_job_id, outcome)`.
    pub async fn enqueue_typed<J: TypedOutboxJob>(
        &mut self,
        job: &J,
    ) -> Result<(String, OutboxEnqueueOutcome), SqliteError> {
        let now = self.env.clock().now_ms();
        self.enqueue_typed_at(job, now).await
    }

    /// Enqueues a strongly-typed [`TypedOutboxJob`] scheduled at `available_at`, returning
    /// `(effective_job_id, outcome)`.
    pub async fn enqueue_typed_at<J: TypedOutboxJob>(
        &mut self,
        job: &J,
        available_at: EpochMs,
    ) -> Result<(String, OutboxEnqueueOutcome), SqliteError> {
        let spec = job
            .to_job_spec(available_at)
            .map_err(map_typed_outbox_err)?;
        self.enqueue(&spec).await
    }

    /// Enqueues a new outbox job inside the active transaction using the injected UUIDv7
    /// generator and wall clock, returning `(effective_job_id, outcome)`.
    pub async fn enqueue(
        &mut self,
        spec: &OutboxJobSpec,
    ) -> Result<(String, OutboxEnqueueOutcome), SqliteError> {
        let now = self.env.clock().now_ms();
        let generated_id: Uuid = self.env.id_generator().next_uuid_v7(now);
        let generated_str = generated_id.to_string();
        let outcome = self.enqueue_with_id(&generated_str, spec).await?;
        let effective_id = match &outcome {
            OutboxEnqueueOutcome::Enqueued => generated_str,
            OutboxEnqueueOutcome::Deduplicated { existing_job_id } => existing_job_id.clone(),
        };
        Ok((effective_id, outcome))
    }

    /// Enqueues a new outbox job with an explicit caller-supplied `job_id` inside the active
    /// transaction, deduplicating on `(topic, dedup_key)` when `dedup_key` is set.
    pub async fn enqueue_with_id(
        &mut self,
        job_id: &str,
        spec: &OutboxJobSpec,
    ) -> Result<OutboxEnqueueOutcome, SqliteError> {
        validate_outbox_job_id(job_id)?;
        if let Some(key) = spec.dedup_key() {
            validate_outbox_dedup_key(key)?;
        }
        let now = self.env.clock().now_ms();
        let payload_json =
            serde_json::to_string(spec.payload()).map_err(SqliteError::Serialization)?;
        let max_attempts = i64::from(spec.max_attempts().max(1));

        if let Some(dedup_key) = spec.dedup_key() {
            let res = sqlx::query(
                "INSERT INTO outbox_jobs (\
                    job_id, topic, dedup_key, payload_json, status, attempts, max_attempts, \
                    lease_owner, lease_expires_at_ms, available_at_ms, last_error, \
                    created_at_ms, updated_at_ms\
                 ) VALUES (\
                    ?1, ?2, ?3, ?4, 'pending', 0, ?5, NULL, NULL, ?6, NULL, ?7, ?7\
                 ) ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING",
            )
            .bind(job_id)
            .bind(spec.topic().as_str())
            .bind(dedup_key)
            .bind(payload_json)
            .bind(max_attempts)
            .bind(spec.available_at().as_millis())
            .bind(now.as_millis())
            .execute(self.env.conn())
            .await
            .map_err(SqliteError::Database)?;

            if res.rows_affected() == 0 {
                let existing: Option<String> = sqlx::query_scalar(
                    "SELECT job_id FROM outbox_jobs WHERE topic = ?1 AND dedup_key = ?2",
                )
                .bind(spec.topic().as_str())
                .bind(dedup_key)
                .fetch_optional(self.env.conn())
                .await
                .map_err(SqliteError::Database)?;
                if let Some(existing_job_id) = existing {
                    return Ok(OutboxEnqueueOutcome::Deduplicated { existing_job_id });
                }
                return Err(SqliteError::DataIntegrity(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "dedup_key",
                    "deduplicated outbox insert skipped without matching existing row",
                )));
            }
            return Ok(OutboxEnqueueOutcome::Enqueued);
        }

        sqlx::query(
            "INSERT INTO outbox_jobs (\
                job_id, topic, dedup_key, payload_json, status, attempts, max_attempts, \
                lease_owner, lease_expires_at_ms, available_at_ms, last_error, \
                created_at_ms, updated_at_ms\
             ) VALUES (\
                ?1, ?2, NULL, ?3, 'pending', 0, ?4, NULL, NULL, ?5, NULL, ?6, ?6\
             )",
        )
        .bind(job_id)
        .bind(spec.topic().as_str())
        .bind(payload_json)
        .bind(max_attempts)
        .bind(spec.available_at().as_millis())
        .bind(now.as_millis())
        .execute(self.env.conn())
        .await
        .map_err(SqliteError::Database)?;
        Ok(OutboxEnqueueOutcome::Enqueued)
    }

    /// Loads a single outbox job by ID.
    pub async fn load_job(&mut self, job_id: &str) -> Result<Option<OutboxJob>, SqliteError> {
        validate_outbox_job_id(job_id)?;
        let row: Option<OutboxRow> = sqlx::query_as(
            "SELECT job_id, topic, dedup_key, payload_json, status, attempts, max_attempts, \
                    available_at_ms, lease_expires_at_ms, lease_owner, last_error, \
                    created_at_ms, updated_at_ms \
             FROM outbox_jobs WHERE job_id = ?1",
        )
        .bind(job_id)
        .fetch_optional(self.env.conn())
        .await
        .map_err(SqliteError::Database)?;
        row.map(decode_outbox_row).transpose()
    }

    /// Requeues a dead-lettered job for fresh delivery (`attempts` reset to `0`).
    pub async fn requeue_dead_letter(&mut self, job_id: &str) -> Result<bool, SqliteError> {
        validate_outbox_job_id(job_id)?;
        let now = self.env.clock().now_ms();
        let res = sqlx::query(
            "UPDATE outbox_jobs \
             SET status = 'pending', \
                 attempts = 0, \
                 available_at_ms = ?1, \
                 lease_owner = NULL, \
                 lease_expires_at_ms = NULL, \
                 updated_at_ms = ?1 \
             WHERE job_id = ?2 AND status = 'dead_letter'",
        )
        .bind(now.as_millis())
        .bind(job_id)
        .execute(self.env.conn())
        .await
        .map_err(SqliteError::Database)?;
        Ok(res.rows_affected() == 1)
    }

    /// Deletes succeeded jobs updated strictly before `cutoff` and returns the deleted row count.
    pub async fn purge_succeeded_before(&mut self, cutoff: EpochMs) -> Result<u64, SqliteError> {
        let res = sqlx::query(
            "DELETE FROM outbox_jobs WHERE status = 'succeeded' AND updated_at_ms < ?1",
        )
        .bind(cutoff.as_millis())
        .execute(self.env.conn())
        .await
        .map_err(SqliteError::Database)?;
        Ok(res.rows_affected())
    }
}

fn decode_outbox_row(row: OutboxRow) -> Result<OutboxJob, SqliteError> {
    let (
        id,
        topic_raw,
        dedup_key,
        payload_json,
        status_raw,
        attempts_raw,
        max_attempts_raw,
        available_at_ms,
        lease_expires_at_ms,
        lease_owner,
        last_error,
        created_at_ms,
        updated_at_ms,
    ) = row;

    let topic = OutboxTopic::parse(&topic_raw).map_err(|_| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "topic",
            "invalid persisted outbox topic",
        ))
    })?;
    let payload: serde_json::Value = serde_json::from_str(&payload_json).map_err(|_| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "payload_json",
            "corrupt persisted outbox payload JSON",
        ))
    })?;
    let status = OutboxStatus::parse(&status_raw).ok_or_else(|| {
        SqliteError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "status",
            format!("unrecognized persisted outbox status `{status_raw}`"),
        ))
    })?;
    let attempts: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "attempts", attempts_raw)?;
    let max_attempts = decode_positive_max_attempts(max_attempts_raw)?;

    Ok(OutboxJob {
        id,
        topic,
        dedup_key,
        payload,
        status,
        attempts,
        max_attempts,
        available_at: EpochMs::from_millis(available_at_ms),
        lease_until: lease_expires_at_ms.map(EpochMs::from_millis),
        lease_owner,
        last_error,
        created_at: EpochMs::from_millis(created_at_ms),
        updated_at: EpochMs::from_millis(updated_at_ms),
    })
}

/// Pool-backed SQLite outbox store implementing [`OutboxStore`] for
/// [`crate::shared::outbox::worker::OutboxWorker`].
#[derive(Debug, Clone)]
pub struct SqliteOutboxStore {
    pool: SqlitePoolHandle,
}

impl SqliteOutboxStore {
    #[must_use]
    pub const fn new(pool: SqlitePoolHandle) -> Self {
        Self { pool }
    }

    /// Loads a single outbox job by ID directly on the concurrent read-only reader pool
    /// (zero explicit `BEGIN`/`ROLLBACK` transaction overhead).
    pub async fn load_job(&self, job_id: &str) -> Result<Option<OutboxJob>, SqliteError> {
        validate_outbox_job_id(job_id)?;
        let row: Option<OutboxRow> = sqlx::query_as(
            "SELECT job_id, topic, dedup_key, payload_json, status, attempts, max_attempts, \
                    available_at_ms, lease_expires_at_ms, lease_owner, last_error, \
                    created_at_ms, updated_at_ms \
             FROM outbox_jobs WHERE job_id = ?1",
        )
        .bind(job_id)
        .fetch_optional(self.pool.reader_pool())
        .await
        .map_err(SqliteError::Database)?;
        row.map(decode_outbox_row).transpose()
    }
}

impl OutboxStore for SqliteOutboxStore {
    type Error = SqliteError;

    /// Probes for due or lease-expired jobs directly on the concurrent read-only reader pool so
    /// idle poll ticks never contend on SQLite's `BEGIN IMMEDIATE` writer lock and incur zero
    /// explicit `BEGIN`/`ROLLBACK` overhead.
    async fn has_due_jobs(&self, now: EpochMs) -> Result<bool, Self::Error> {
        let now_ms = now.as_millis();
        let exists: i64 = sqlx::query_scalar(
            "SELECT EXISTS(\
                 SELECT 1 FROM outbox_jobs \
                 WHERE (status = 'pending' AND available_at_ms <= ?1) \
                    OR (status = 'leased' AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= ?1)\
             )",
        )
        .bind(now_ms)
        .fetch_one(self.pool.reader_pool())
        .await
        .map_err(SqliteError::Database)?;
        Ok(exists != 0)
    }

    async fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, Self::Error> {
        validate_outbox_owner(owner)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let now_ms = now.as_millis();
        let lease_expires_ms = now.saturating_add_duration(lease_duration).as_millis();

        let mut tx = self.pool.begin().await?;
        let rows: Vec<OutboxRow> = sqlx::query_as(
            "UPDATE outbox_jobs \
             SET status = 'leased', \
                 attempts = attempts + 1, \
                 lease_owner = ?1, \
                 lease_expires_at_ms = ?2, \
                 updated_at_ms = ?3 \
             WHERE job_id IN (\
                 SELECT job_id FROM outbox_jobs \
                 WHERE (status = 'pending' AND available_at_ms <= ?3) \
                    OR (status = 'leased' AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= ?3) \
                 ORDER BY available_at_ms ASC, created_at_ms ASC, job_id ASC \
                 LIMIT ?4\
             ) \
             RETURNING job_id, topic, dedup_key, payload_json, status, \
                       attempts, max_attempts, available_at_ms, lease_expires_at_ms, \
                       lease_owner, last_error, created_at_ms, updated_at_ms",
        )
        .bind(owner)
        .bind(lease_expires_ms)
        .bind(now_ms)
        .bind(limit_i64)
        .fetch_all(tx.conn())
        .await
        .map_err(SqliteError::Database)?;
        tx.commit().await?;

        let mut jobs: Vec<OutboxJob> = rows
            .into_iter()
            .map(decode_outbox_row)
            .collect::<Result<_, _>>()?;
        jobs.sort_by(|a, b| {
            a.available_at
                .cmp(&b.available_at)
                .then_with(|| a.created_at.cmp(&b.created_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(jobs)
    }

    async fn ack(
        &self,
        job_id: &str,
        owner: &str,
        lease_generation: u32,
        now: EpochMs,
    ) -> Result<bool, Self::Error> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = i64::from(lease_generation);
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE outbox_jobs \
             SET status = 'succeeded', \
                 lease_owner = NULL, \
                 lease_expires_at_ms = NULL, \
                 updated_at_ms = ?1 \
             WHERE job_id = ?2 AND status = 'leased' AND lease_owner = ?3 AND attempts = ?4",
        )
        .bind(now.as_millis())
        .bind(job_id)
        .bind(owner)
        .bind(expected_attempts)
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }

    async fn fail(
        &self,
        job_id: &str,
        owner: &str,
        lease_generation: u32,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, Self::Error> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = i64::from(lease_generation);

        let mut tx = self.pool.begin().await?;
        let row: Option<(i64, i64)> = sqlx::query_as(
            "SELECT attempts, max_attempts FROM outbox_jobs \
             WHERE job_id = ?1 AND status = 'leased' AND lease_owner = ?2 AND attempts = ?3",
        )
        .bind(job_id)
        .bind(owner)
        .bind(expected_attempts)
        .fetch_optional(tx.conn())
        .await
        .map_err(SqliteError::Database)?;

        let Some((attempts_raw, max_attempts_raw)) = row else {
            let _ = tx.rollback().await;
            return Ok(OutboxFailureAction::LeaseLost);
        };
        let attempts: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "attempts", attempts_raw)?;
        let max_attempts = decode_positive_max_attempts(max_attempts_raw)?;

        let action =
            decide_outbox_failure(job_id, attempts, max_attempts, now, retry_class, policy);
        let safe_reason = sanitize_outbox_error(reason);
        let now_ms = now.as_millis();

        let rows_affected = match action {
            OutboxFailureAction::RetryAt(next_at) => sqlx::query(
                "UPDATE outbox_jobs \
                 SET status = 'pending', \
                     available_at_ms = ?1, \
                     lease_owner = NULL, \
                     lease_expires_at_ms = NULL, \
                     last_error = ?2, \
                     updated_at_ms = ?3 \
                 WHERE job_id = ?4 AND status = 'leased' AND lease_owner = ?5 AND attempts = ?6",
            )
            .bind(next_at.as_millis())
            .bind(safe_reason)
            .bind(now_ms)
            .bind(job_id)
            .bind(owner)
            .bind(expected_attempts)
            .execute(tx.conn())
            .await
            .map_err(SqliteError::Database)?
            .rows_affected(),
            OutboxFailureAction::DeadLetter => sqlx::query(
                "UPDATE outbox_jobs \
                 SET status = 'dead_letter', \
                     lease_owner = NULL, \
                     lease_expires_at_ms = NULL, \
                     last_error = ?1, \
                     updated_at_ms = ?2 \
                 WHERE job_id = ?3 AND status = 'leased' AND lease_owner = ?4 AND attempts = ?5",
            )
            .bind(safe_reason)
            .bind(now_ms)
            .bind(job_id)
            .bind(owner)
            .bind(expected_attempts)
            .execute(tx.conn())
            .await
            .map_err(SqliteError::Database)?
            .rows_affected(),
            OutboxFailureAction::LeaseLost => 0,
        };

        tx.commit().await?;
        if rows_affected == 1 {
            Ok(action)
        } else {
            Ok(OutboxFailureAction::LeaseLost)
        }
    }

    async fn renew_lease(
        &self,
        job_id: &str,
        owner: &str,
        lease_generation: u32,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, Self::Error> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = i64::from(lease_generation);
        let lease_expires_ms = now.saturating_add_duration(lease_duration).as_millis();
        let mut tx = self.pool.begin().await?;
        let res = sqlx::query(
            "UPDATE outbox_jobs \
             SET lease_expires_at_ms = ?1, \
                 updated_at_ms = ?2 \
             WHERE job_id = ?3 AND status = 'leased' AND lease_owner = ?4 AND attempts = ?5",
        )
        .bind(lease_expires_ms)
        .bind(now.as_millis())
        .bind(job_id)
        .bind(owner)
        .bind(expected_attempts)
        .execute(tx.conn())
        .await
        .map_err(SqliteError::Database)?;
        tx.commit().await?;
        Ok(res.rows_affected() == 1)
    }
}

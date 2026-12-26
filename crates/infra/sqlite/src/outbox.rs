//! Transactional SQLite outbox store delegating retry/dead-letter transitions to
//! [`svrkit_core::outbox::decide_outbox_failure`].
//!
//! # Contract
//! - **Caller-owned schema**: explicitly include [`SqliteOutboxStore::schema_ddl`] or
//!   [`outbox_jobs_migration`] in application migrations; no hidden DDL runs on open.
//! - **Atomic business + outbox write**: call [`SqliteOutboxStore::enqueue`] inside the same
//!   [`rusqlite::Transaction`] as the domain write.
//! - **Worker integration**: wrap a [`SqlitePool`] with [`SqlitePoolOutboxStore`] to plug
//!   directly into [`svrkit_runtime::OutboxWorker`].

use std::time::Duration;

use rusqlite::{OptionalExtension as _, Row, Transaction, params};
use svrkit_core::outbox::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy,
    OutboxStatus, OutboxTopic, OutboxValidationError, decide_outbox_failure, sanitize_outbox_error,
    validate_outbox_dedup_key, validate_outbox_job_id, validate_outbox_owner,
};
use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_runtime::AsyncOutboxStore;

use crate::error::{SqliteError, classify_sqlite_error_chain};
use crate::pool::SqlitePool;
use crate::pure::Migration;

/// Canonical SQLite table name storing transactional outbox jobs.
pub const OUTBOX_JOBS_TABLE: &str = "outbox_jobs";

/// Explicit DDL for the `outbox_jobs` table and due/dedup indexes.
const OUTBOX_JOBS_DDL: &str = "\
CREATE TABLE IF NOT EXISTS outbox_jobs (
    job_id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    dedup_key TEXT,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL,
    available_at_ms INTEGER NOT NULL,
    lease_until_ms INTEGER,
    lease_owner TEXT,
    last_error TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup
    ON outbox_jobs (topic, dedup_key)
    WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_outbox_jobs_due
    ON outbox_jobs (status, available_at_ms, lease_until_ms);";

/// Constructs an explicit [`Migration`] creating the `outbox_jobs` table at `version`.
#[must_use]
pub const fn outbox_jobs_migration(version: i64) -> Migration {
    SqliteOutboxStore::new().migration(version)
}

/// Protocol-agnostic error returned by SQLite outbox operations.
#[derive(Debug, thiserror::Error)]
pub enum SqliteOutboxError {
    #[error("invalid outbox input: {0}")]
    Validation(#[from] OutboxValidationError),
    #[error("corrupt outbox job row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQLite outbox error: {0}")]
    Sqlite(#[from] SqliteError),
}

impl From<SqliteOutboxError> for svrkit_core::ApplicationError {
    fn from(err: SqliteOutboxError) -> Self {
        match err {
            SqliteOutboxError::Validation(err) => {
                Self::bad_request("INVALID_OUTBOX_INPUT", "Invalid outbox job input")
                    .with_detail(err.to_string())
            }
            SqliteOutboxError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqliteOutboxError::Sqlite(err) => Self::from(err),
        }
    }
}

impl From<rusqlite::Error> for SqliteOutboxError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::from(value))
    }
}

impl ClassifyRetry for SqliteOutboxError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::Validation(_) | Self::Corrupt(_) => RetryClass::Permanent,
            Self::Sqlite(err) => classify_sqlite_error_chain(err),
        }
    }
}

/// In-transaction SQLite outbox operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteOutboxStore;

impl SqliteOutboxStore {
    /// Creates a [`SqliteOutboxStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating the SQLite `outbox_jobs` table and indices.
    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        OUTBOX_JOBS_DDL
    }

    /// Constructs an explicit [`Migration`] creating the `outbox_jobs` table at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_outbox_jobs", self.schema_ddl())
    }

    /// Enqueues a new outbox job inside `tx`.
    ///
    /// When `spec.dedup_key` is `Some` and a job already exists with the same `(topic, dedup_key)`,
    /// returns [`OutboxEnqueueOutcome::Deduplicated`] without overwriting the existing job.
    pub fn enqueue(
        tx: &Transaction<'_>,
        job_id: &str,
        spec: &OutboxJobSpec,
        now: EpochMs,
    ) -> Result<OutboxEnqueueOutcome, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        if let Some(ref key) = spec.dedup_key {
            validate_outbox_dedup_key(key)?;
        }
        let payload_json = serde_json::to_string(&spec.payload).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "payload_json",
                "failed to serialize outbox payload JSON",
            ))
        })?;
        let max_attempts = i64::from(spec.max_attempts.max(1));

        if let Some(ref dedup_key) = spec.dedup_key {
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO outbox_jobs (
                    job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                    available_at_ms, lease_until_ms, lease_owner, last_error,
                    created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 'pending', 0, ?5, ?6, NULL, NULL, NULL, ?7, ?7)",
                params![
                    job_id,
                    spec.topic.as_str(),
                    dedup_key,
                    payload_json,
                    max_attempts,
                    spec.available_at.as_millis(),
                    now.as_millis(),
                ],
            )?;
            if inserted == 0 {
                let existing_id: Option<String> = tx
                    .query_row(
                        "SELECT job_id FROM outbox_jobs WHERE topic = ?1 AND dedup_key = ?2",
                        params![spec.topic.as_str(), dedup_key],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(existing_job_id) = existing_id {
                    return Ok(OutboxEnqueueOutcome::Deduplicated { existing_job_id });
                }
                return Err(SqliteOutboxError::Corrupt(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "job_id",
                    "duplicate job_id conflicted during deduplicated outbox insert",
                )));
            }
            return Ok(OutboxEnqueueOutcome::Enqueued);
        }

        tx.execute(
            "INSERT INTO outbox_jobs (
                job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                available_at_ms, lease_until_ms, lease_owner, last_error,
                created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, NULL, ?3, 'pending', 0, ?4, ?5, NULL, NULL, NULL, ?6, ?6)",
            params![
                job_id,
                spec.topic.as_str(),
                payload_json,
                max_attempts,
                spec.available_at.as_millis(),
                now.as_millis(),
            ],
        )?;
        Ok(OutboxEnqueueOutcome::Enqueued)
    }

    /// Claims up to `limit` due `pending` or expired-lease `leased` jobs for `owner`.
    pub fn claim_batch(
        tx: &Transaction<'_>,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, SqliteOutboxError> {
        validate_outbox_owner(owner)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let lease_until = now.saturating_add_duration(lease_duration);

        let due_ids: Vec<String> = {
            let mut stmt = tx.prepare_cached(
                "SELECT job_id FROM outbox_jobs
                 WHERE (status = 'pending' AND available_at_ms <= ?1)
                    OR (status = 'leased' AND lease_until_ms IS NOT NULL AND lease_until_ms <= ?1)
                 ORDER BY available_at_ms ASC, job_id ASC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now.as_millis(), limit_i64], |row| row.get(0))?;
            let mut ids = Vec::new();
            for row in rows {
                ids.push(row?);
            }
            ids
        };

        let mut claimed = Vec::with_capacity(due_ids.len());
        for id in due_ids {
            let updated = tx.execute(
                "UPDATE outbox_jobs
                 SET status = 'leased',
                     attempts = attempts + 1,
                     lease_owner = ?1,
                     lease_until_ms = ?2,
                     updated_at_ms = ?3
                 WHERE job_id = ?4
                   AND ((status = 'pending' AND available_at_ms <= ?3)
                     OR (status = 'leased' AND lease_until_ms IS NOT NULL AND lease_until_ms <= ?3))",
                params![owner, lease_until.as_millis(), now.as_millis(), id],
            )?;
            if updated == 1
                && let Some(job) = Self::load_job(tx, &id)?
            {
                claimed.push(job);
            }
        }
        Ok(claimed)
    }

    /// Extends an active lease held by `owner`. Returns `false` if the lease was lost.
    pub fn renew_lease(
        tx: &Transaction<'_>,
        job_id: &str,
        owner: &str,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<bool, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let lease_until = now.saturating_add_duration(lease_duration);
        let updated = tx.execute(
            "UPDATE outbox_jobs
             SET lease_until_ms = ?1, updated_at_ms = ?2
             WHERE job_id = ?3 AND status = 'leased' AND lease_owner = ?4",
            params![lease_until.as_millis(), now.as_millis(), job_id, owner],
        )?;
        Ok(updated == 1)
    }

    /// Marks a leased job completed if still owned by `owner`.
    pub fn ack(
        tx: &Transaction<'_>,
        job_id: &str,
        owner: &str,
        now: EpochMs,
    ) -> Result<bool, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let updated = tx.execute(
            "UPDATE outbox_jobs
             SET status = 'completed',
                 lease_owner = NULL,
                 lease_until_ms = NULL,
                 updated_at_ms = ?1
             WHERE job_id = ?2 AND status = 'leased' AND lease_owner = ?3",
            params![now.as_millis(), job_id, owner],
        )?;
        Ok(updated == 1)
    }

    /// Records a dispatch failure for a leased job, applying [`decide_outbox_failure`].
    pub fn fail(
        tx: &Transaction<'_>,
        job_id: &str,
        owner: &str,
        reason: &str,
        retry_class: RetryClass,
        policy: OutboxRetryPolicy,
        now: EpochMs,
    ) -> Result<OutboxFailureAction, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        validate_outbox_owner(owner)?;
        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT attempts, max_attempts FROM outbox_jobs
                 WHERE job_id = ?1 AND status = 'leased' AND lease_owner = ?2",
                params![job_id, owner],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((attempts_i64, max_attempts_i64)) = row else {
            return Ok(OutboxFailureAction::DeadLetter);
        };
        let attempts = u32::try_from(attempts_i64).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "attempts",
                "attempts out of u32 range",
            ))
        })?;
        let max_attempts = u32::try_from(max_attempts_i64).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "max_attempts",
                "max_attempts out of u32 range",
            ))
        })?;

        let action =
            decide_outbox_failure(job_id, attempts, max_attempts, now, retry_class, policy);
        let safe_reason = sanitize_outbox_error(reason);
        match action {
            OutboxFailureAction::RetryAt(next_at) => {
                tx.execute(
                    "UPDATE outbox_jobs
                     SET status = 'pending',
                         available_at_ms = ?1,
                         lease_owner = NULL,
                         lease_until_ms = NULL,
                         last_error = ?2,
                         updated_at_ms = ?3
                     WHERE job_id = ?4 AND status = 'leased' AND lease_owner = ?5",
                    params![
                        next_at.as_millis(),
                        safe_reason,
                        now.as_millis(),
                        job_id,
                        owner
                    ],
                )?;
            }
            OutboxFailureAction::DeadLetter => {
                tx.execute(
                    "UPDATE outbox_jobs
                     SET status = 'dead_lettered',
                         lease_owner = NULL,
                         lease_until_ms = NULL,
                         last_error = ?1,
                         updated_at_ms = ?2
                     WHERE job_id = ?3 AND status = 'leased' AND lease_owner = ?4",
                    params![safe_reason, now.as_millis(), job_id, owner],
                )?;
            }
        }
        Ok(action)
    }

    /// Requeues a dead-lettered job for fresh delivery (resets `attempts` to `0`).
    pub fn requeue_dead_letter(
        tx: &Transaction<'_>,
        job_id: &str,
        now: EpochMs,
    ) -> Result<bool, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        let updated = tx.execute(
            "UPDATE outbox_jobs
             SET status = 'pending',
                 attempts = 0,
                 available_at_ms = ?1,
                 lease_owner = NULL,
                 lease_until_ms = NULL,
                 updated_at_ms = ?1
             WHERE job_id = ?2 AND status = 'dead_lettered'",
            params![now.as_millis(), job_id],
        )?;
        Ok(updated == 1)
    }

    /// Deletes completed jobs updated before `cutoff` and returns the number of deleted rows.
    pub fn purge_completed_before(
        tx: &Transaction<'_>,
        cutoff: EpochMs,
    ) -> Result<u64, SqliteOutboxError> {
        let deleted = tx.execute(
            "DELETE FROM outbox_jobs WHERE status = 'completed' AND updated_at_ms < ?1",
            params![cutoff.as_millis()],
        )?;
        Ok(u64::try_from(deleted).unwrap_or(u64::MAX))
    }

    /// Loads a single outbox job by ID.
    pub fn load_job(
        tx: &Transaction<'_>,
        job_id: &str,
    ) -> Result<Option<OutboxJob>, SqliteOutboxError> {
        validate_outbox_job_id(job_id)?;
        let row = tx
            .query_row(
                "SELECT job_id, topic, dedup_key, payload_json, status, attempts, max_attempts,
                        available_at_ms, lease_until_ms, lease_owner, last_error,
                        created_at_ms, updated_at_ms
                 FROM outbox_jobs WHERE job_id = ?1",
                params![job_id],
                decode_outbox_row,
            )
            .optional()?;
        match row {
            Some(Ok(job)) => Ok(Some(job)),
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }
}

fn decode_outbox_row(row: &Row<'_>) -> rusqlite::Result<Result<OutboxJob, SqliteOutboxError>> {
    let id: String = row.get(0)?;
    let topic_raw: String = row.get(1)?;
    let dedup_key: Option<String> = row.get(2)?;
    let payload_raw: String = row.get(3)?;
    let status_raw: String = row.get(4)?;
    let attempts_raw: i64 = row.get(5)?;
    let max_attempts_raw: i64 = row.get(6)?;
    let available_at_ms: i64 = row.get(7)?;
    let lease_until_ms: Option<i64> = row.get(8)?;
    let lease_owner: Option<String> = row.get(9)?;
    let last_error: Option<String> = row.get(10)?;
    let created_at_ms: i64 = row.get(11)?;
    let updated_at_ms: i64 = row.get(12)?;

    let parsed = (|| -> Result<OutboxJob, SqliteOutboxError> {
        let topic = OutboxTopic::parse(&topic_raw).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "topic",
                "invalid topic",
            ))
        })?;
        let payload = serde_json::from_str(&payload_raw).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "payload_json",
                "invalid JSON payload",
            ))
        })?;
        let status = OutboxStatus::parse(&status_raw).ok_or_else(|| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "status",
                "unrecognized outbox status",
            ))
        })?;
        let attempts = u32::try_from(attempts_raw).map_err(|_| {
            SqliteOutboxError::Corrupt(DataIntegrityError::new(
                OUTBOX_JOBS_TABLE,
                "attempts",
                "negative or overflowing attempts",
            ))
        })?;
        let max_attempts = u32::try_from(max_attempts_raw)
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| {
                SqliteOutboxError::Corrupt(DataIntegrityError::new(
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
            available_at: EpochMs::from_millis(available_at_ms),
            lease_until: lease_until_ms.map(EpochMs::from_millis),
            lease_owner,
            last_error,
            created_at: EpochMs::from_millis(created_at_ms),
            updated_at: EpochMs::from_millis(updated_at_ms),
        })
    })();

    Ok(parsed)
}

/// Pool-backed async adapter implementing [`svrkit_runtime::AsyncOutboxStore`] for
/// [`svrkit_runtime::OutboxWorker`].
#[derive(Debug, Clone)]
pub struct SqlitePoolOutboxStore {
    pool: SqlitePool,
}

impl SqlitePoolOutboxStore {
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl AsyncOutboxStore for SqlitePoolOutboxStore {
    type Error = SqliteOutboxError;

    async fn claim_batch(
        &self,
        owner: &str,
        limit: usize,
        lease_duration: Duration,
        now: EpochMs,
    ) -> Result<Vec<OutboxJob>, Self::Error> {
        let owner = owner.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqliteOutboxStore::claim_batch(tx, &owner, limit, lease_duration, now)
            })
            .await
    }

    async fn ack(&self, job_id: &str, owner: &str, now: EpochMs) -> Result<bool, Self::Error> {
        let job_id = job_id.to_owned();
        let owner = owner.to_owned();
        self.pool
            .write_tx_async(move |tx| SqliteOutboxStore::ack(tx, &job_id, &owner, now))
            .await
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
        let job_id = job_id.to_owned();
        let owner = owner.to_owned();
        let reason = reason.to_owned();
        self.pool
            .write_tx_async(move |tx| {
                SqliteOutboxStore::fail(tx, &job_id, &owner, &reason, retry_class, policy, now)
            })
            .await
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use svrkit_core::outbox::OutboxDispatchOutcome;
    use svrkit_runtime::{EpochClock, OutboxWorker, OutboxWorkerConfig};

    use super::*;

    #[test]
    fn enqueue_dedup_claim_lease_expiry_retry_and_requeue_lifecycle() {
        let pool = SqlitePool::open_in_memory().expect("open");
        pool.migrate(&[outbox_jobs_migration(1)]).expect("migrate");

        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let topic = OutboxTopic::parse("notify.email").expect("topic");
        let spec = OutboxJobSpec::new(topic, serde_json::json!({"to": "a@example.com"}), t0)
            .with_dedup_key("welcome:u-1")
            .expect("dedup")
            .with_max_attempts(2);

        let first = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::enqueue(tx, "job-1", &spec, t0)
            })
            .expect("enqueue 1");
        assert_eq!(first, OutboxEnqueueOutcome::Enqueued);

        let dup = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::enqueue(tx, "job-2", &spec, t0)
            })
            .expect("enqueue dup");
        assert_eq!(
            dup,
            OutboxEnqueueOutcome::Deduplicated {
                existing_job_id: "job-1".to_owned()
            }
        );

        let lease = Duration::from_secs(10);
        let claimed = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::claim_batch(tx, "w-1", 4, lease, t0)
            })
            .expect("claim");
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].attempts, 1);

        // Another worker cannot claim before lease expiry.
        let empty = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::claim_batch(
                    tx,
                    "w-2",
                    4,
                    lease,
                    EpochMs::from_millis(t0.as_millis() + 5_000),
                )
            })
            .expect("claim before expiry");
        assert!(empty.is_empty());

        // Lease expires -> w-2 reclaims (attempts becomes 2).
        let t_exp = EpochMs::from_millis(t0.as_millis() + 10_000);
        let reclaimed = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::claim_batch(tx, "w-2", 4, lease, t_exp)
            })
            .expect("reclaim");
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].attempts, 2);
        assert_eq!(reclaimed[0].lease_owner.as_deref(), Some("w-2"));

        // Failing at attempt 2/2 dead-letters the job.
        let policy = OutboxRetryPolicy::default().with_jitter_ratio_pct(0);
        let action = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::fail(
                    tx,
                    "job-1",
                    "w-2",
                    "timeout",
                    RetryClass::Transient,
                    policy,
                    t_exp,
                )
            })
            .expect("fail");
        assert_eq!(action, OutboxFailureAction::DeadLetter);

        // Operator requeues dead-lettered job, then w-3 claims & acks it.
        let requeued = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::requeue_dead_letter(
                    tx,
                    "job-1",
                    EpochMs::from_millis(t_exp.as_millis() + 1_000),
                )
            })
            .expect("requeue");
        assert!(requeued);

        let t3 = EpochMs::from_millis(t_exp.as_millis() + 1_000);
        let claimed3 = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::claim_batch(tx, "w-3", 4, lease, t3)
            })
            .expect("claim 3");
        assert_eq!(claimed3.len(), 1);
        assert_eq!(claimed3[0].attempts, 1);

        let acked = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::ack(tx, "job-1", "w-3", t3)
            })
            .expect("ack");
        assert!(acked);

        let purged = pool
            .write_tx::<_, SqliteOutboxError, _>(|tx| {
                SqliteOutboxStore::purge_completed_before(
                    tx,
                    EpochMs::from_millis(t3.as_millis() + 1),
                )
            })
            .expect("purge");
        assert_eq!(purged, 1);
    }

    #[tokio::test]
    async fn sqlite_pool_outbox_store_drives_runtime_worker() {
        let pool = SqlitePool::open_in_memory().expect("open");
        pool.migrate(&[outbox_jobs_migration(1)]).expect("migrate");
        let now = EpochMs::from_millis(1_700_000_000_000);
        let spec = OutboxJobSpec::new(
            OutboxTopic::parse("workflow.notify").expect("topic"),
            serde_json::json!({"ok": true}),
            now,
        );
        pool.write_tx::<_, SqliteOutboxError, _>(|tx| {
            SqliteOutboxStore::enqueue(tx, "job-async-1", &spec, now)
        })
        .expect("enqueue");

        let store = SqlitePoolOutboxStore::new(pool.clone());
        let worker = OutboxWorker::new(
            store,
            |_job| async { OutboxDispatchOutcome::Ack },
            EpochClock::fixed_millis(now.as_millis()),
            OutboxWorkerConfig::new("sqlite-worker").expect("cfg"),
        );
        let summary = worker.run_once().await.expect("run_once");
        assert_eq!(summary.claimed, 1);
        assert_eq!(summary.acked, 1);
    }

    #[tokio::test]
    async fn sqlite_outbox_claim_future_drop_is_cancellation_safe() {
        use std::future::Future as _;
        use std::pin::pin;
        use std::task::{Context, Poll, Waker};

        let pool = SqlitePool::open_in_memory().expect("open");
        pool.migrate(&[outbox_jobs_migration(1)]).expect("migrate");
        let now = EpochMs::from_millis(1_700_000_000_000);
        let spec = OutboxJobSpec::new(
            OutboxTopic::parse("order.paid").expect("topic"),
            serde_json::json!({"id": 1}),
            now,
        );
        pool.write_tx::<_, SqliteOutboxError, _>(|tx| {
            SqliteOutboxStore::enqueue(tx, "job-cancel-1", &spec, now)
        })
        .expect("enqueue");

        let store = SqlitePoolOutboxStore::new(pool.clone());
        let cancelled = {
            let mut fut = pin!(store.claim_batch(
                "worker-cancel",
                4,
                std::time::Duration::from_secs(30),
                now
            ));
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            matches!(fut.as_mut().poll(&mut cx), Poll::Pending)
        };
        assert!(
            cancelled,
            "offloaded SQLite outbox claim must yield Pending on first poll"
        );

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Post-cancellation DB state must be strictly atomic: either cleanly pending (unclaimed)
        // or cleanly leased with valid lease_owner + lease_until, never half-written.
        let (status, owner, lease_until): (String, Option<String>, Option<i64>) = pool
            .read::<_, SqliteOutboxError, _>(|conn| {
                conn.query_row(
                    "SELECT status, lease_owner, lease_until_ms FROM outbox_jobs WHERE job_id = 'job-cancel-1'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .map_err(SqliteOutboxError::from)
            })
            .expect("query job");
        match status.as_str() {
            "pending" => {
                assert!(owner.is_none());
                assert!(lease_until.is_none());
            }
            "leased" => {
                assert_eq!(owner.as_deref(), Some("worker-cancel"));
                assert_eq!(lease_until, Some(now.saturating_add(30_000).as_millis()));
            }
            other => panic!("unexpected post-cancel status: {other}"),
        }
    }
}

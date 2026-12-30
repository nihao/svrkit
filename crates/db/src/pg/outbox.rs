//! Native PostgreSQL transactional outbox (`"{schema}".outbox_jobs`) with dual partial indexes,
//! deterministic `FOR UPDATE SKIP LOCKED` claiming, lease-ownership-verified heartbeats, and
//! blanket [`PgOutboxTxExt`] capability inversion over [`PgTxEnv`].

use std::time::Duration;

use crate::pg::{PgError, PgPoolHandle, PgSchema, PgTimestamptz, PgTxEnv, decode_checked_int};
use sqlx::types::Json as SqlxJson;
use svrkit_core::{DataIntegrityError, EpochMs, NamespacedMigration, RetryClass};
use uuid::Uuid;

use crate::shared::outbox::model::{
    OutboxEnqueueOutcome, OutboxFailureAction, OutboxJob, OutboxJobSpec, OutboxRetryPolicy,
    OutboxStatus, OutboxTopic, decide_outbox_failure, sanitize_outbox_error,
    validate_outbox_dedup_key, validate_outbox_owner,
};
use crate::shared::outbox::typed::{TypedOutboxError, TypedOutboxJob};
use crate::shared::outbox::worker::OutboxStore;

/// Canonical infrastructure table name for transactional outbox jobs (always schema-qualified).
pub const OUTBOX_JOBS_TABLE: &str = "outbox_jobs";

fn parse_job_uuid(job_id: &str) -> Result<Uuid, PgError> {
    Uuid::parse_str(job_id).map_err(|source| PgError::InvalidOutboxJobId {
        raw: job_id.to_owned(),
        source,
    })
}

fn map_typed_outbox_err(err: TypedOutboxError) -> PgError {
    match err {
        TypedOutboxError::Validation(v) => PgError::OutboxValidation(v),
        TypedOutboxError::EncodeJson(j) => PgError::Serialization(j),
        TypedOutboxError::DecodeJson(j) => PgError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "payload",
            j.to_string(),
        )),
        TypedOutboxError::TopicMismatch { .. } => PgError::InvalidConfig(err.to_string()),
    }
}

fn decode_positive_max_attempts(raw: i32) -> Result<u32, PgError> {
    let val: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "max_attempts", raw)?;
    if val == 0 {
        return Err(PgError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "max_attempts",
            "non-positive persisted max_attempts",
        )));
    }
    Ok(val)
}

fn encode_lease_generation(lease_generation: u32) -> Result<i32, PgError> {
    i32::try_from(lease_generation).map_err(|_| {
        PgError::InvalidInput(format!(
            "outbox lease_generation `{lease_generation}` exceeds PostgreSQL INTEGER range"
        ))
    })
}

/// Generates the schema-qualified native PostgreSQL DDL for `"{schema}".outbox_jobs` with
/// `CHECK` constraints, optional deduplication partial unique index, and dual partial indexes
/// for pending dispatch and expired-lease reclamation.
pub fn outbox_jobs_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let table = schema.qualify_table(OUTBOX_JOBS_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {table} (\
            job_id UUID PRIMARY KEY, \
            topic TEXT NOT NULL, \
            dedup_key TEXT, \
            payload JSONB NOT NULL, \
            status TEXT NOT NULL CHECK (status IN ('pending', 'leased', 'succeeded', 'dead_letter')), \
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0), \
            max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1), \
            lease_owner TEXT, \
            lease_expires_at TIMESTAMPTZ, \
            available_at TIMESTAMPTZ NOT NULL, \
            last_error TEXT, \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL\
        );\n\
        CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_jobs_topic_dedup \
            ON {table} (topic, dedup_key) \
            WHERE dedup_key IS NOT NULL;\n\
        CREATE INDEX IF NOT EXISTS idx_outbox_jobs_pending \
            ON {table} (available_at ASC, created_at ASC, job_id ASC) \
            WHERE status = 'pending';\n\
        CREATE INDEX IF NOT EXISTS idx_outbox_jobs_leased \
            ON {table} (lease_expires_at ASC) \
            WHERE status = 'leased';"
    ))
}

/// Returns the infrastructure [`NamespacedMigration`] creating `"{schema}".outbox_jobs`.
pub fn outbox_migration(schema: &PgSchema, version: i64) -> Result<NamespacedMigration, PgError> {
    let ddl = outbox_jobs_ddl(schema)?;
    Ok(NamespacedMigration::namespaced(
        "svrkit_outbox",
        version,
        "svrkit_pg_outbox_jobs",
        ddl,
    ))
}

/// Blanket PostgreSQL extension trait adding `tx.outbox()` to every [`PgTxEnv`] implementation
/// so domain writes and outbox job enqueues commit atomically in the same ACID transaction.
pub trait PgOutboxTxExt: PgTxEnv {
    /// Returns a transaction-scoped outbox repository borrowing this transaction environment.
    fn outbox(&mut self) -> PgOutboxRepo<'_, Self> {
        PgOutboxRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgOutboxTxExt for T {}

/// Transaction-scoped PostgreSQL outbox repository created via [`PgOutboxTxExt::outbox`].
pub struct PgOutboxRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

type OutboxRow = (
    Uuid,
    String,
    Option<String>,
    SqlxJson<serde_json::Value>,
    String,
    i32,
    i32,
    PgTimestamptz,
    Option<PgTimestamptz>,
    Option<String>,
    Option<String>,
    PgTimestamptz,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgOutboxRepo<'_, E> {
    /// Enqueues a strongly-typed [`TypedOutboxJob`] due immediately at the transaction clock's
    /// current time, returning `(effective_job_id, outcome)`.
    pub async fn enqueue_typed<J: TypedOutboxJob>(
        &mut self,
        job: &J,
    ) -> Result<(Uuid, OutboxEnqueueOutcome), PgError> {
        let now = self.env.clock().now_ms();
        self.enqueue_typed_at(job, now).await
    }

    /// Enqueues a strongly-typed [`TypedOutboxJob`] scheduled at `available_at`, returning
    /// `(effective_job_id, outcome)`.
    pub async fn enqueue_typed_at<J: TypedOutboxJob>(
        &mut self,
        job: &J,
        available_at: EpochMs,
    ) -> Result<(Uuid, OutboxEnqueueOutcome), PgError> {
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
    ) -> Result<(Uuid, OutboxEnqueueOutcome), PgError> {
        let now = self.env.clock().now_ms();
        let generated_id = self.env.id_generator().next_uuid_v7(now);
        let outcome = self.enqueue_with_id(generated_id, spec).await?;
        let effective_id = match &outcome {
            OutboxEnqueueOutcome::Enqueued => generated_id,
            OutboxEnqueueOutcome::Deduplicated { existing_job_id } => {
                parse_job_uuid(existing_job_id)?
            }
        };
        Ok((effective_id, outcome))
    }

    /// Enqueues a new outbox job with an explicit caller-supplied `job_id` inside the active
    /// transaction, deduplicating on `(topic, dedup_key)` when `dedup_key` is set.
    pub async fn enqueue_with_id(
        &mut self,
        job_id: Uuid,
        spec: &OutboxJobSpec,
    ) -> Result<OutboxEnqueueOutcome, PgError> {
        if let Some(key) = spec.dedup_key() {
            validate_outbox_dedup_key(key)?;
        }
        let now = self.env.clock().now_ms();
        let table = self
            .env
            .default_schema()
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let max_attempts = i32::try_from(spec.max_attempts().max(1)).unwrap_or(i32::MAX);
        let available_at = PgTimestamptz::from_epoch_ms(spec.available_at());
        let now_ts = PgTimestamptz::from_epoch_ms(now);

        if let Some(dedup_key) = spec.dedup_key() {
            let insert_sql = format!(
                "INSERT INTO {table} (\
                    job_id, topic, dedup_key, payload, status, attempts, max_attempts, \
                    lease_owner, lease_expires_at, available_at, last_error, \
                    created_at, updated_at\
                 ) VALUES (\
                    $1, $2, $3, $4, 'pending', 0, $5, NULL, NULL, $6, NULL, $7, $7\
                 ) ON CONFLICT (topic, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING"
            );
            let res = sqlx::query(&insert_sql)
                .bind(job_id)
                .bind(spec.topic().as_str())
                .bind(dedup_key)
                .bind(SqlxJson(spec.payload()))
                .bind(max_attempts)
                .bind(available_at)
                .bind(now_ts)
                .execute(self.env.conn())
                .await
                .map_err(PgError::Database)?;

            if res.rows_affected() == 0 {
                let select_sql =
                    format!("SELECT job_id FROM {table} WHERE topic = $1 AND dedup_key = $2");
                let existing: Option<Uuid> = sqlx::query_scalar(&select_sql)
                    .bind(spec.topic().as_str())
                    .bind(dedup_key)
                    .fetch_optional(self.env.conn())
                    .await
                    .map_err(PgError::Database)?;
                if let Some(existing_id) = existing {
                    return Ok(OutboxEnqueueOutcome::Deduplicated {
                        existing_job_id: existing_id.to_string(),
                    });
                }
                return Err(PgError::DataIntegrity(DataIntegrityError::new(
                    OUTBOX_JOBS_TABLE,
                    "dedup_key",
                    "deduplicated outbox insert skipped without matching existing row",
                )));
            }
            return Ok(OutboxEnqueueOutcome::Enqueued);
        }

        let insert_sql = format!(
            "INSERT INTO {table} (\
                job_id, topic, dedup_key, payload, status, attempts, max_attempts, \
                lease_owner, lease_expires_at, available_at, last_error, \
                created_at, updated_at\
             ) VALUES (\
                $1, $2, NULL, $3, 'pending', 0, $4, NULL, NULL, $5, NULL, $6, $6\
             )"
        );
        sqlx::query(&insert_sql)
            .bind(job_id)
            .bind(spec.topic().as_str())
            .bind(SqlxJson(spec.payload()))
            .bind(max_attempts)
            .bind(available_at)
            .bind(now_ts)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(OutboxEnqueueOutcome::Enqueued)
    }

    /// Loads a single outbox job by `job_id`.
    pub async fn load_job(&mut self, job_id: Uuid) -> Result<Option<OutboxJob>, PgError> {
        let table = self
            .env
            .default_schema()
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let select_sql = format!(
            "SELECT job_id, topic, dedup_key, payload, status, attempts, max_attempts, \
                    available_at, lease_expires_at, lease_owner, last_error, \
                    created_at, updated_at \
             FROM {table} WHERE job_id = $1"
        );
        let row: Option<OutboxRow> = sqlx::query_as(&select_sql)
            .bind(job_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_outbox_row).transpose()
    }

    /// Requeues a dead-lettered job for fresh delivery (`attempts` reset to `0`).
    pub async fn requeue_dead_letter(&mut self, job_id: Uuid) -> Result<bool, PgError> {
        let now = self.env.clock().now_ms();
        let table = self
            .env
            .default_schema()
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let update_sql = format!(
            "UPDATE {table} \
             SET status = 'pending', \
                 attempts = 0, \
                 available_at = $1, \
                 lease_owner = NULL, \
                 lease_expires_at = NULL, \
                 updated_at = $1 \
             WHERE job_id = $2 AND status = 'dead_letter'"
        );
        let res = sqlx::query(&update_sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(job_id)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected() == 1)
    }

    /// Deletes succeeded jobs updated strictly before `cutoff` and returns the deleted row count.
    pub async fn purge_succeeded_before(&mut self, cutoff: EpochMs) -> Result<u64, PgError> {
        let table = self
            .env
            .default_schema()
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let delete_sql =
            format!("DELETE FROM {table} WHERE status = 'succeeded' AND updated_at < $1");
        let res = sqlx::query(&delete_sql)
            .bind(PgTimestamptz::from_epoch_ms(cutoff))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected())
    }
}

fn decode_outbox_row(row: OutboxRow) -> Result<OutboxJob, PgError> {
    let (
        job_id,
        topic_raw,
        dedup_key,
        SqlxJson(payload),
        status_raw,
        attempts_raw,
        max_attempts_raw,
        available_at,
        lease_expires_at,
        lease_owner,
        last_error,
        created_at,
        updated_at,
    ) = row;

    let topic = OutboxTopic::parse(&topic_raw).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "topic",
            "invalid persisted outbox topic",
        ))
    })?;
    let status = OutboxStatus::parse(&status_raw).ok_or_else(|| {
        PgError::DataIntegrity(DataIntegrityError::new(
            OUTBOX_JOBS_TABLE,
            "status",
            format!("unrecognized persisted outbox status `{status_raw}`"),
        ))
    })?;
    let attempts: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "attempts", attempts_raw)?;
    let max_attempts = decode_positive_max_attempts(max_attempts_raw)?;

    Ok(OutboxJob {
        id: job_id.to_string(),
        topic,
        dedup_key,
        payload,
        status,
        attempts,
        max_attempts,
        available_at: available_at.as_epoch_ms(),
        lease_until: lease_expires_at.map(PgTimestamptz::as_epoch_ms),
        lease_owner,
        last_error,
        created_at: created_at.as_epoch_ms(),
        updated_at: updated_at.as_epoch_ms(),
    })
}

/// Pool-backed PostgreSQL outbox store implementing [`OutboxStore`] for
/// [`crate::shared::outbox::worker::OutboxWorker`].
#[derive(Debug, Clone)]
pub struct PgOutboxStore {
    pool: PgPoolHandle,
    schema: PgSchema,
}

impl PgOutboxStore {
    /// Creates a [`PgOutboxStore`] targeting `pool.default_schema()`.
    #[must_use]
    pub fn new(pool: PgPoolHandle) -> Self {
        let schema = pool.default_schema().clone();
        Self { pool, schema }
    }

    /// Overrides the target schema for this store.
    #[must_use]
    pub fn with_schema(mut self, schema: PgSchema) -> Self {
        self.schema = schema;
        self
    }

    #[must_use]
    pub const fn schema(&self) -> &PgSchema {
        &self.schema
    }

    /// Loads a single outbox job by UUID directly on the pool (zero extra `BEGIN`/`ROLLBACK` RTT).
    pub async fn load_job(&self, job_id: Uuid) -> Result<Option<OutboxJob>, PgError> {
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let select_sql = format!(
            "SELECT job_id, topic, dedup_key, payload, status, attempts, max_attempts, \
                    available_at, lease_expires_at, lease_owner, last_error, \
                    created_at, updated_at \
             FROM {table} WHERE job_id = $1"
        );
        let row: Option<OutboxRow> = sqlx::query_as(&select_sql)
            .bind(job_id)
            .fetch_optional(self.pool.pool())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_outbox_row).transpose()
    }
}

impl OutboxStore for PgOutboxStore {
    type Error = PgError;

    /// Lightweight read-only probe checking whether at least one due or lease-expired job exists
    /// directly on the pool (zero `BEGIN`/`COMMIT` transaction overhead).
    async fn has_due_jobs(&self, now: EpochMs) -> Result<bool, Self::Error> {
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let probe_sql = format!(
            "SELECT EXISTS(\
                 SELECT 1 FROM {table} \
                 WHERE (status = 'pending' AND available_at <= $1) \
                    OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1)\
             )"
        );
        let exists: bool = sqlx::query_scalar(&probe_sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .fetch_one(self.pool.pool())
            .await
            .map_err(PgError::Database)?;
        Ok(exists)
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
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let now_ts = PgTimestamptz::from_epoch_ms(now);
        let lease_expires_ts =
            PgTimestamptz::from_epoch_ms(now.saturating_add_duration(lease_duration));

        let claim_sql = format!(
            "WITH due AS (\
                SELECT job_id \
                FROM {table} \
                WHERE (status = 'pending' AND available_at <= $1) \
                   OR (status = 'leased' AND lease_expires_at IS NOT NULL AND lease_expires_at <= $1) \
                ORDER BY available_at ASC, created_at ASC, job_id ASC \
                FOR UPDATE SKIP LOCKED \
                LIMIT $2\
             ) \
             UPDATE {table} AS t \
             SET status = 'leased', \
                 attempts = t.attempts + 1, \
                 lease_owner = $3, \
                 lease_expires_at = $4, \
                 updated_at = $1 \
             FROM due \
             WHERE t.job_id = due.job_id \
             RETURNING t.job_id, t.topic, t.dedup_key, t.payload, t.status, \
                       t.attempts, t.max_attempts, t.available_at, t.lease_expires_at, \
                       t.lease_owner, t.last_error, t.created_at, t.updated_at"
        );

        let rows: Vec<OutboxRow> = sqlx::query_as(&claim_sql)
            .bind(now_ts)
            .bind(limit_i64)
            .bind(owner)
            .bind(lease_expires_ts)
            .fetch_all(self.pool.pool())
            .await
            .map_err(PgError::Database)?;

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
        let uuid = parse_job_uuid(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = encode_lease_generation(lease_generation)?;
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let update_sql = format!(
            "UPDATE {table} \
             SET status = 'succeeded', \
                 lease_owner = NULL, \
                 lease_expires_at = NULL, \
                 updated_at = $1 \
             WHERE job_id = $2 AND status = 'leased' AND lease_owner = $3 AND attempts = $4"
        );
        let res = sqlx::query(&update_sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(uuid)
            .bind(owner)
            .bind(expected_attempts)
            .execute(self.pool.pool())
            .await
            .map_err(PgError::Database)?;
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
        let uuid = parse_job_uuid(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = encode_lease_generation(lease_generation)?;
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;

        let select_sql = format!(
            "SELECT attempts, max_attempts \
             FROM {table} \
             WHERE job_id = $1 AND status = 'leased' AND lease_owner = $2 AND attempts = $3 \
             FOR UPDATE"
        );
        let mut tx = self.pool.begin().await?;
        let row: Option<(i32, i32)> = sqlx::query_as(&select_sql)
            .bind(uuid)
            .bind(owner)
            .bind(expected_attempts)
            .fetch_optional(tx.conn())
            .await
            .map_err(PgError::Database)?;

        let Some((attempts_raw, max_attempts_raw)) = row else {
            let _ = tx.rollback().await;
            return Ok(OutboxFailureAction::LeaseLost);
        };
        let attempts: u32 = decode_checked_int(OUTBOX_JOBS_TABLE, "attempts", attempts_raw)?;
        let max_attempts = decode_positive_max_attempts(max_attempts_raw)?;

        let action =
            decide_outbox_failure(job_id, attempts, max_attempts, now, retry_class, policy);
        let safe_reason = sanitize_outbox_error(reason);
        let now_ts = PgTimestamptz::from_epoch_ms(now);

        let rows_affected = match action {
            OutboxFailureAction::RetryAt(next_at) => {
                let update_sql = format!(
                    "UPDATE {table} \
                     SET status = 'pending', \
                         available_at = $1, \
                         lease_owner = NULL, \
                         lease_expires_at = NULL, \
                         last_error = $2, \
                         updated_at = $3 \
                     WHERE job_id = $4 AND status = 'leased' AND lease_owner = $5 AND attempts = $6"
                );
                sqlx::query(&update_sql)
                    .bind(PgTimestamptz::from_epoch_ms(next_at))
                    .bind(safe_reason)
                    .bind(now_ts)
                    .bind(uuid)
                    .bind(owner)
                    .bind(expected_attempts)
                    .execute(tx.conn())
                    .await
                    .map_err(PgError::Database)?
                    .rows_affected()
            }
            OutboxFailureAction::DeadLetter => {
                let update_sql = format!(
                    "UPDATE {table} \
                     SET status = 'dead_letter', \
                         lease_owner = NULL, \
                         lease_expires_at = NULL, \
                         last_error = $1, \
                         updated_at = $2 \
                     WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4 AND attempts = $5"
                );
                sqlx::query(&update_sql)
                    .bind(safe_reason)
                    .bind(now_ts)
                    .bind(uuid)
                    .bind(owner)
                    .bind(expected_attempts)
                    .execute(tx.conn())
                    .await
                    .map_err(PgError::Database)?
                    .rows_affected()
            }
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
        let uuid = parse_job_uuid(job_id)?;
        validate_outbox_owner(owner)?;
        let expected_attempts = encode_lease_generation(lease_generation)?;
        let table = self
            .schema
            .qualify_table(OUTBOX_JOBS_TABLE)
            .map_err(PgError::from)?;
        let lease_expires_ts =
            PgTimestamptz::from_epoch_ms(now.saturating_add_duration(lease_duration));
        let update_sql = format!(
            "UPDATE {table} \
             SET lease_expires_at = $1, \
                 updated_at = $2 \
             WHERE job_id = $3 AND status = 'leased' AND lease_owner = $4 AND attempts = $5"
        );
        let res = sqlx::query(&update_sql)
            .bind(lease_expires_ts)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(uuid)
            .bind(owner)
            .bind(expected_attempts)
            .execute(self.pool.pool())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbox_ddl_contains_native_types_checks_and_dual_partial_indexes()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("app")?;
        let ddl = outbox_jobs_ddl(&schema)?;
        assert!(ddl.contains("\"app\".\"outbox_jobs\""));
        assert!(ddl.contains("job_id UUID PRIMARY KEY"));
        assert!(ddl.contains("payload JSONB NOT NULL"));
        assert!(
            ddl.contains("CHECK (status IN ('pending', 'leased', 'succeeded', 'dead_letter'))")
        );
        assert!(ddl.contains("attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0)"));
        assert!(ddl.contains("max_attempts INTEGER NOT NULL CHECK (max_attempts >= 1)"));
        assert!(ddl.contains("lease_expires_at TIMESTAMPTZ"));
        assert!(ddl.contains("idx_outbox_jobs_pending"));
        assert!(
            ddl.contains("(available_at ASC, created_at ASC, job_id ASC) WHERE status = 'pending'")
        );
        assert!(ddl.contains("idx_outbox_jobs_leased"));
        assert!(ddl.contains("(lease_expires_at ASC) WHERE status = 'leased'"));
        assert_eq!(OutboxStatus::parse("pending"), Some(OutboxStatus::Pending));
        assert_eq!(OutboxStatus::parse("leased"), Some(OutboxStatus::Leased));
        assert_eq!(
            OutboxStatus::parse("succeeded"),
            Some(OutboxStatus::Completed)
        );
        assert_eq!(
            OutboxStatus::parse("dead_letter"),
            Some(OutboxStatus::DeadLettered)
        );
        assert_eq!(OutboxStatus::parse("unknown"), None);
        Ok(())
    }
}

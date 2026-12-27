//! Unified SQLite + PostgreSQL persistence adapter for [`ApprovalInstance`] snapshots and
//! structured [`ApprovalEvent`] audit trails backed by `svrkit-db`.
//!
//! - [`SqlWorkflowStore`] operates on a caller-owned `&mut DbTx<'_>` so business mutations and
//!   workflow state transitions commit in a single atomic transaction.
//! - [`SqlWorkflowPoolStore`] wraps [`Db`] and implements [`WorkflowStore`].

use svrkit_core::{
    ApplicationError, ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact,
};
use svrkit_db::{Db, DbError, DbTx, Migration, query};

use crate::approval::{
    ApprovalEvent, ApprovalEventKind, ApprovalInstance, ApprovalStatus, ApprovalTransition,
};
pub use crate::approval::{WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE};
use crate::port::{WorkflowStore, WorkflowStoreError};

/// Portable DDL for `workflow_instances` and `workflow_events` (identical on SQLite & PostgreSQL).
pub const WORKFLOW_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS workflow_instances (
    instance_id TEXT PRIMARY KEY,
    workflow_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    initiator_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_step BIGINT NOT NULL,
    version BIGINT NOT NULL,
    state_json TEXT NOT NULL,
    deadline_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflow_instances_deadline
    ON workflow_instances (status, deadline_at_ms)
    WHERE status = 'pending' AND deadline_at_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS workflow_events (
    instance_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    event_kind TEXT NOT NULL,
    step_index BIGINT NOT NULL,
    actor_id TEXT,
    detail TEXT,
    occurred_at_ms BIGINT NOT NULL,
    PRIMARY KEY (instance_id, version),
    FOREIGN KEY (instance_id) REFERENCES workflow_instances(instance_id) ON DELETE CASCADE
);";

/// Protocol-agnostic errors returned by SQL workflow persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum SqlWorkflowError {
    #[error("workflow instance `{instance_id}` already exists")]
    AlreadyExists { instance_id: String },
    #[error(
        "workflow instance `{instance_id}` version conflict (expected version {expected_version})"
    )]
    VersionConflict {
        instance_id: String,
        expected_version: u64,
    },
    #[error("corrupt workflow persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQL workflow error: {0}")]
    Db(#[from] DbError),
}

impl From<SqlWorkflowError> for ApplicationError {
    fn from(err: SqlWorkflowError) -> Self {
        match err {
            SqlWorkflowError::AlreadyExists { .. } => {
                Self::conflict("WORKFLOW_ALREADY_EXISTS", err.to_string())
            }
            SqlWorkflowError::VersionConflict { .. } => {
                Self::conflict("WORKFLOW_VERSION_CONFLICT", err.to_string())
            }
            SqlWorkflowError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqlWorkflowError::Db(err) => Self::from(err),
        }
    }
}

impl ClassifyRetry for SqlWorkflowError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::AlreadyExists { .. } => RetryClass::Permanent,
            Self::VersionConflict { .. } => RetryClass::Transient,
            Self::Corrupt(_) => RetryClass::Permanent,
            Self::Db(err) => err.retry_class(),
        }
    }
}

impl From<SqlWorkflowError> for WorkflowStoreError {
    fn from(err: SqlWorkflowError) -> Self {
        match err {
            SqlWorkflowError::AlreadyExists { instance_id } => Self::AlreadyExists { instance_id },
            SqlWorkflowError::VersionConflict {
                instance_id,
                expected_version,
            } => Self::VersionConflict {
                instance_id,
                expected_version,
            },
            SqlWorkflowError::Corrupt(fact) => Self::Corrupt(fact),
            SqlWorkflowError::Db(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// In-transaction SQLite/PostgreSQL workflow persistence store operating on `&mut DbTx<'_>`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqlWorkflowStore;

impl SqlWorkflowStore {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        WORKFLOW_SCHEMA_DDL
    }

    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_workflow_tables", WORKFLOW_SCHEMA_DDL)
    }

    /// Persists a newly created [`ApprovalTransition`] inside `tx`.
    pub async fn create_instance(
        tx: &mut DbTx<'_>,
        created: &ApprovalTransition,
    ) -> Result<(), SqlWorkflowError> {
        let inst = &created.next;
        let state_json = serde_json::to_string(inst).map_err(|_| {
            SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "failed to serialize ApprovalInstance",
            ))
        })?;
        let current_step = i64::try_from(inst.current_step).unwrap_or(i64::MAX);
        let version = i64::try_from(inst.version).unwrap_or(i64::MAX);

        if let Err(err) = query(
            "INSERT INTO workflow_instances (
                instance_id, workflow_kind, subject_id, initiator_id, status, current_step,
                version, state_json, deadline_at_ms, created_at_ms, updated_at_ms
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(inst.instance_id.as_str())
        .bind(inst.workflow_kind.as_str())
        .bind(inst.subject_id.as_str())
        .bind(inst.initiator_id.as_str())
        .bind(inst.status.as_str())
        .bind(current_step)
        .bind(version)
        .bind(state_json)
        .bind(inst.step_deadline_at)
        .bind(inst.created_at)
        .bind(inst.updated_at)
        .execute(tx)
        .await
        {
            if err.is_unique_violation() {
                return Err(SqlWorkflowError::AlreadyExists {
                    instance_id: inst.instance_id.clone(),
                });
            }
            return Err(err.into());
        }

        insert_event(tx, &created.event).await
    }

    /// Atomically persists an [`ApprovalTransition`] guarded by optimistic concurrency on
    /// `expected_version`.
    pub async fn commit_transition(
        tx: &mut DbTx<'_>,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), SqlWorkflowError> {
        let inst = &transition.next;
        let state_json = serde_json::to_string(inst).map_err(|_| {
            SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "failed to serialize ApprovalInstance",
            ))
        })?;
        let current_step = i64::try_from(inst.current_step).unwrap_or(i64::MAX);
        let new_version = i64::try_from(inst.version).unwrap_or(i64::MAX);
        let expected_v = i64::try_from(expected_version).unwrap_or(i64::MAX);

        let res = query(
            "UPDATE workflow_instances
             SET status = $1,
                 current_step = $2,
                 version = $3,
                 state_json = $4,
                 deadline_at_ms = $5,
                 updated_at_ms = $6
             WHERE instance_id = $7 AND version = $8",
        )
        .bind(inst.status.as_str())
        .bind(current_step)
        .bind(new_version)
        .bind(state_json)
        .bind(inst.step_deadline_at)
        .bind(inst.updated_at)
        .bind(inst.instance_id.as_str())
        .bind(expected_v)
        .execute(tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(SqlWorkflowError::VersionConflict {
                instance_id: inst.instance_id.clone(),
                expected_version,
            });
        }

        insert_event(tx, &transition.event).await
    }

    /// Loads an [`ApprovalInstance`] by ID, failing closed on corrupt JSON or mismatched columns.
    pub async fn load_instance(
        tx: &mut DbTx<'_>,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, SqlWorkflowError> {
        let row = query(
            "SELECT status, state_json, version FROM workflow_instances WHERE instance_id = $1",
        )
        .bind(instance_id)
        .fetch_optional(tx)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let status_raw: String = row.try_get("status")?;
        let state_json: String = row.try_get("state_json")?;
        let version_raw: i64 = row.try_get("version")?;

        let status = ApprovalStatus::parse(&status_raw).ok_or_else(|| {
            SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "status",
                "unrecognized approval status",
            ))
        })?;
        let version = u64::try_from(version_raw).map_err(|_| {
            SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "version",
                "negative version column",
            ))
        })?;
        let inst: ApprovalInstance = serde_json::from_str(&state_json).map_err(|_| {
            SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "corrupt ApprovalInstance JSON",
            ))
        })?;
        if inst.status != status || inst.version != version {
            return Err(SqlWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "indexed status/version diverged from state_json snapshot",
            )));
        }
        Ok(Some(inst))
    }

    /// Lists all persisted [`ApprovalEvent`] entries for `instance_id` in ascending version order.
    pub async fn list_events(
        tx: &mut DbTx<'_>,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, SqlWorkflowError> {
        let rows = query(
            "SELECT version, event_kind, step_index, actor_id, detail, occurred_at_ms
             FROM workflow_events
             WHERE instance_id = $1
             ORDER BY version ASC",
        )
        .bind(instance_id)
        .fetch_all(tx)
        .await?;

        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            let version_raw: i64 = row.try_get("version")?;
            let kind_raw: String = row.try_get("event_kind")?;
            let step_raw: i64 = row.try_get("step_index")?;
            let actor_id: Option<String> = row.try_get("actor_id")?;
            let detail: Option<String> = row.try_get("detail")?;
            let occurred_at: EpochMs = row.try_get("occurred_at_ms")?;

            let version = u64::try_from(version_raw).map_err(|_| {
                SqlWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "version",
                    "negative event version",
                ))
            })?;
            let kind = ApprovalEventKind::parse(&kind_raw).ok_or_else(|| {
                SqlWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "event_kind",
                    "unrecognized approval event kind",
                ))
            })?;
            let step_index = usize::try_from(step_raw).map_err(|_| {
                SqlWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "step_index",
                    "negative step_index",
                ))
            })?;
            events.push(ApprovalEvent {
                instance_id: instance_id.to_owned(),
                version,
                kind,
                step_index,
                actor_id,
                detail,
                occurred_at,
            });
        }
        Ok(events)
    }

    /// Lists up to `limit` pending workflow instance IDs whose step deadline is `<= now`.
    pub async fn list_overdue_instance_ids(
        tx: &mut DbTx<'_>,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, SqlWorkflowError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let rows = query(
            "SELECT instance_id FROM workflow_instances
             WHERE status = 'pending'
               AND deadline_at_ms IS NOT NULL
               AND deadline_at_ms <= $1
             ORDER BY deadline_at_ms ASC, instance_id ASC
             LIMIT $2",
        )
        .bind(now)
        .bind(limit_i64)
        .fetch_all(tx)
        .await?;

        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            ids.push(row.try_get("instance_id")?);
        }
        Ok(ids)
    }
}

async fn insert_event(tx: &mut DbTx<'_>, event: &ApprovalEvent) -> Result<(), SqlWorkflowError> {
    let version = i64::try_from(event.version).unwrap_or(i64::MAX);
    let step_index = i64::try_from(event.step_index).unwrap_or(i64::MAX);
    query(
        "INSERT INTO workflow_events (
            instance_id, version, event_kind, step_index, actor_id, detail, occurred_at_ms
         ) VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(event.instance_id.as_str())
    .bind(version)
    .bind(event.kind.as_str())
    .bind(step_index)
    .bind(event.actor_id.as_deref())
    .bind(event.detail.as_deref())
    .bind(event.occurred_at)
    .execute(tx)
    .await?;
    Ok(())
}

/// Pool-backed SQLite/PostgreSQL workflow adapter implementing [`WorkflowStore`].
#[derive(Debug, Clone)]
pub struct SqlWorkflowPoolStore {
    db: Db,
}

impl SqlWorkflowPoolStore {
    #[must_use]
    pub const fn new(db: Db) -> Self {
        Self { db }
    }
}

impl WorkflowStore for SqlWorkflowPoolStore {
    async fn create_instance(
        &self,
        created: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlWorkflowError::from)?;
        SqlWorkflowStore::create_instance(&mut tx, created).await?;
        tx.commit().await.map_err(SqlWorkflowError::from)?;
        Ok(())
    }

    async fn commit_transition(
        &self,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlWorkflowError::from)?;
        SqlWorkflowStore::commit_transition(&mut tx, expected_version, transition).await?;
        tx.commit().await.map_err(SqlWorkflowError::from)?;
        Ok(())
    }

    async fn load_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, WorkflowStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlWorkflowError::from)?;
        Ok(SqlWorkflowStore::load_instance(&mut tx, instance_id).await?)
    }

    async fn list_events(
        &self,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, WorkflowStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlWorkflowError::from)?;
        Ok(SqlWorkflowStore::list_events(&mut tx, instance_id).await?)
    }

    async fn list_overdue_instance_ids(
        &self,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, WorkflowStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlWorkflowError::from)?;
        Ok(SqlWorkflowStore::list_overdue_instance_ids(&mut tx, now, limit).await?)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use svrkit_db::{Db, SqlitePoolConfig};

    use super::*;

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn sql_workflow_pool_store_passes_shared_contract_on_in_memory_and_wal() {
        let mem = Db::open_in_memory().await.expect("in-memory db");
        mem.migrate(&[SqlWorkflowStore::new().migration(1)])
            .await
            .expect("migrate");
        let mem_store = SqlWorkflowPoolStore::new(mem);
        crate::testing::contract::run_workflow_contract(&mem_store)
            .await
            .expect("in-memory sqlite workflow store must pass shared contract");

        let dir = tempfile::tempdir().expect("tempdir");
        let wal = Db::open_sqlite_file(
            dir.path().join("workflow.db"),
            SqlitePoolConfig::new().with_read_pool_size(2),
        )
        .await
        .expect("wal db");
        wal.migrate(&[SqlWorkflowStore::new().migration(1)])
            .await
            .expect("migrate wal");
        let wal_store = SqlWorkflowPoolStore::new(wal);
        crate::testing::contract::run_workflow_contract(&wal_store)
            .await
            .expect("wal sqlite workflow store must pass shared contract");
    }
}

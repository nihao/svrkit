//! In-transaction SQLite persistence adapter for [`crate::ApprovalInstance`] snapshots
//! and structured [`crate::ApprovalEvent`] audit trails.
//!
//! # Contract
//! - **Caller-owned schema**: explicitly include [`SqliteWorkflowStore::schema_ddl`] or
//!   [`workflow_schema_migration`] in application migrations; no hidden DDL runs on open.
//! - **Optimistic concurrency**: [`SqliteWorkflowStore::commit_transition`] checks
//!   `version = expected_version` before updating and returns [`SqliteWorkflowError::VersionConflict`]
//!   on concurrent mutation.

use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_sqlite::rusqlite::{self, OptionalExtension as _, Transaction, params};
use svrkit_sqlite::{Migration, SqliteError, SqlitePool, classify_sqlite_error_chain};

use crate::port::{WorkflowStore, WorkflowStoreError};

use crate::pure::{
    ApprovalEvent, ApprovalEventKind, ApprovalInstance, ApprovalStatus, ApprovalTransition,
};
pub use crate::pure::{WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE};

/// Explicit DDL for `workflow_instances` and `workflow_events` tables and indexes.
const WORKFLOW_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS workflow_instances (
    instance_id TEXT PRIMARY KEY,
    workflow_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    initiator_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_step INTEGER NOT NULL,
    version INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    deadline_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workflow_instances_deadline
    ON workflow_instances (status, deadline_at_ms)
    WHERE status = 'pending' AND deadline_at_ms IS NOT NULL;
CREATE TABLE IF NOT EXISTS workflow_events (
    instance_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    event_kind TEXT NOT NULL,
    step_index INTEGER NOT NULL,
    actor_id TEXT,
    detail TEXT,
    occurred_at_ms INTEGER NOT NULL,
    PRIMARY KEY (instance_id, version),
    FOREIGN KEY (instance_id) REFERENCES workflow_instances(instance_id) ON DELETE CASCADE
);";

/// Constructs an explicit [`Migration`] creating the workflow tables at `version`.
#[must_use]
pub const fn workflow_schema_migration(version: i64) -> Migration {
    SqliteWorkflowStore::new().migration(version)
}

/// Protocol-agnostic errors returned by SQLite workflow persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum SqliteWorkflowError {
    #[error(
        "workflow instance `{instance_id}` version conflict (expected version {expected_version})"
    )]
    VersionConflict {
        instance_id: String,
        expected_version: u64,
    },
    #[error("corrupt workflow persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("SQLite workflow error: {0}")]
    Sqlite(#[from] SqliteError),
}

impl From<SqliteWorkflowError> for svrkit_core::ApplicationError {
    fn from(err: SqliteWorkflowError) -> Self {
        match err {
            SqliteWorkflowError::VersionConflict { .. } => {
                Self::conflict("WORKFLOW_VERSION_CONFLICT", err.to_string())
            }
            SqliteWorkflowError::Corrupt(fact) => Self::corrupt_fact(fact),
            SqliteWorkflowError::Sqlite(err) => Self::from(err),
        }
    }
}

impl From<rusqlite::Error> for SqliteWorkflowError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sqlite(SqliteError::from(value))
    }
}

impl ClassifyRetry for SqliteWorkflowError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::VersionConflict { .. } => RetryClass::Transient,
            Self::Corrupt(_) => RetryClass::Permanent,
            Self::Sqlite(err) => classify_sqlite_error_chain(err),
        }
    }
}

/// In-transaction SQLite workflow persistence operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct SqliteWorkflowStore;

impl SqliteWorkflowStore {
    /// Creates a [`SqliteWorkflowStore`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns explicit, idempotent DDL creating the SQLite workflow tables and indices.
    #[must_use]
    pub const fn schema_ddl(&self) -> &'static str {
        WORKFLOW_SCHEMA_DDL
    }

    /// Constructs an explicit [`Migration`] creating workflow tables at `version`.
    #[must_use]
    pub const fn migration(&self, version: i64) -> Migration {
        Migration::new(version, "create_workflow_tables", self.schema_ddl())
    }

    /// Persists a newly created [`ApprovalTransition`] (from [`ApprovalInstance::start`]).
    pub fn create_instance(
        tx: &Transaction<'_>,
        created: &ApprovalTransition,
    ) -> Result<(), SqliteWorkflowError> {
        let inst = &created.next;
        let state_json = serde_json::to_string(inst).map_err(|_| {
            SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "failed to serialize ApprovalInstance",
            ))
        })?;
        let current_step = i64::try_from(inst.current_step).unwrap_or(i64::MAX);
        let version = i64::try_from(inst.version).unwrap_or(i64::MAX);

        tx.execute(
            "INSERT INTO workflow_instances (
                instance_id, workflow_kind, subject_id, initiator_id, status, current_step,
                version, state_json, deadline_at_ms, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                inst.instance_id,
                inst.workflow_kind,
                inst.subject_id,
                inst.initiator_id,
                inst.status.as_str(),
                current_step,
                version,
                state_json,
                inst.step_deadline_at.map(EpochMs::as_millis),
                inst.created_at.as_millis(),
                inst.updated_at.as_millis(),
            ],
        )?;
        insert_event(tx, &created.event)?;
        Ok(())
    }

    /// Atomically persists an [`ApprovalTransition`] guarded by optimistic concurrency on
    /// `expected_version`.
    pub fn commit_transition(
        tx: &Transaction<'_>,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), SqliteWorkflowError> {
        let inst = &transition.next;
        let state_json = serde_json::to_string(inst).map_err(|_| {
            SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "failed to serialize ApprovalInstance",
            ))
        })?;
        let current_step = i64::try_from(inst.current_step).unwrap_or(i64::MAX);
        let new_version = i64::try_from(inst.version).unwrap_or(i64::MAX);
        let expected_v = i64::try_from(expected_version).unwrap_or(i64::MAX);

        let updated = tx.execute(
            "UPDATE workflow_instances
             SET status = ?1,
                 current_step = ?2,
                 version = ?3,
                 state_json = ?4,
                 deadline_at_ms = ?5,
                 updated_at_ms = ?6
             WHERE instance_id = ?7 AND version = ?8",
            params![
                inst.status.as_str(),
                current_step,
                new_version,
                state_json,
                inst.step_deadline_at.map(EpochMs::as_millis),
                inst.updated_at.as_millis(),
                inst.instance_id,
                expected_v,
            ],
        )?;

        if updated == 0 {
            return Err(SqliteWorkflowError::VersionConflict {
                instance_id: inst.instance_id.clone(),
                expected_version,
            });
        }

        insert_event(tx, &transition.event)?;
        Ok(())
    }

    /// Loads an [`ApprovalInstance`] by ID, failing closed on corrupt JSON or mismatched columns.
    pub fn load_instance(
        tx: &Transaction<'_>,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, SqliteWorkflowError> {
        let row: Option<(String, String, i64)> = tx
            .query_row(
                "SELECT status, state_json, version FROM workflow_instances WHERE instance_id = ?1",
                params![instance_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((status_raw, state_json, version_raw)) = row else {
            return Ok(None);
        };
        let status = ApprovalStatus::parse(&status_raw).ok_or_else(|| {
            SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "status",
                "unrecognized approval status",
            ))
        })?;
        let version = u64::try_from(version_raw).map_err(|_| {
            SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "version",
                "negative version column",
            ))
        })?;
        let inst: ApprovalInstance = serde_json::from_str(&state_json).map_err(|_| {
            SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "corrupt ApprovalInstance JSON",
            ))
        })?;
        if inst.status != status || inst.version != version {
            return Err(SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "indexed status/version diverged from state_json snapshot",
            )));
        }
        Ok(Some(inst))
    }

    /// Lists all persisted [`ApprovalEvent`] entries for `instance_id` in ascending version order.
    pub fn list_events(
        tx: &Transaction<'_>,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, SqliteWorkflowError> {
        let mut stmt = tx.prepare_cached(
            "SELECT version, event_kind, step_index, actor_id, detail, occurred_at_ms
             FROM workflow_events
             WHERE instance_id = ?1
             ORDER BY version ASC",
        )?;
        let rows = stmt.query_map(params![instance_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, i64>(5)?,
            ))
        })?;

        let mut events = Vec::new();
        for row in rows {
            let (version_raw, kind_raw, step_raw, actor_id, detail, occurred_ms) = row?;
            let version = u64::try_from(version_raw).map_err(|_| {
                SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "version",
                    "negative event version",
                ))
            })?;
            let kind = ApprovalEventKind::parse(&kind_raw).ok_or_else(|| {
                SqliteWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "event_kind",
                    "unrecognized approval event kind",
                ))
            })?;
            let step_index = usize::try_from(step_raw).map_err(|_| {
                SqliteWorkflowError::Corrupt(DataIntegrityError::new(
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
                occurred_at: EpochMs::from_millis(occurred_ms),
            });
        }
        Ok(events)
    }

    /// Lists up to `limit` pending workflow instance IDs whose step deadline is `<= now`.
    pub fn list_overdue_instance_ids(
        tx: &Transaction<'_>,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, SqliteWorkflowError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = tx.prepare_cached(
            "SELECT instance_id FROM workflow_instances
             WHERE status = 'pending'
               AND deadline_at_ms IS NOT NULL
               AND deadline_at_ms <= ?1
             ORDER BY deadline_at_ms ASC, instance_id ASC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![now.as_millis(), limit_i64], |row| row.get(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(row?);
        }
        Ok(ids)
    }
}

fn insert_event(tx: &Transaction<'_>, event: &ApprovalEvent) -> Result<(), SqliteWorkflowError> {
    let version = i64::try_from(event.version).unwrap_or(i64::MAX);
    let step_index = i64::try_from(event.step_index).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT INTO workflow_events (
            instance_id, version, event_kind, step_index, actor_id, detail, occurred_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.instance_id,
            version,
            event.kind.as_str(),
            step_index,
            event.actor_id,
            event.detail,
            event.occurred_at.as_millis(),
        ],
    )?;
    Ok(())
}

impl From<SqliteWorkflowError> for WorkflowStoreError {
    fn from(err: SqliteWorkflowError) -> Self {
        match err {
            SqliteWorkflowError::VersionConflict {
                instance_id,
                expected_version,
            } => Self::VersionConflict {
                instance_id,
                expected_version,
            },
            SqliteWorkflowError::Corrupt(fact) => Self::Corrupt(fact),
            SqliteWorkflowError::Sqlite(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite workflow adapter implementing [`WorkflowStore`] with atomic per-operation
/// transactions.
#[derive(Debug, Clone)]
pub struct SqliteWorkflowPoolStore {
    pool: SqlitePool,
}

impl SqliteWorkflowPoolStore {
    /// Wraps `pool` for atomic [`WorkflowStore`] operations.
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

impl WorkflowStore for SqliteWorkflowPoolStore {
    async fn create_instance(
        &self,
        created: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let created = created.clone();
        self.pool
            .write_tx_async(move |tx| SqliteWorkflowStore::create_instance(tx, &created))
            .await
            .map_err(WorkflowStoreError::from)
    }

    async fn commit_transition(
        &self,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let transition = transition.clone();
        self.pool
            .write_tx_async(move |tx| {
                SqliteWorkflowStore::commit_transition(tx, expected_version, &transition)
            })
            .await
            .map_err(WorkflowStoreError::from)
    }

    async fn load_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, WorkflowStoreError> {
        let id = instance_id.to_owned();
        self.pool
            .read_tx_async(move |tx| SqliteWorkflowStore::load_instance(tx, &id))
            .await
            .map_err(WorkflowStoreError::from)
    }

    async fn list_events(
        &self,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, WorkflowStoreError> {
        let id = instance_id.to_owned();
        self.pool
            .read_tx_async(move |tx| SqliteWorkflowStore::list_events(tx, &id))
            .await
            .map_err(WorkflowStoreError::from)
    }

    async fn list_overdue_instance_ids(
        &self,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, WorkflowStoreError> {
        self.pool
            .read_tx_async(move |tx| SqliteWorkflowStore::list_overdue_instance_ids(tx, now, limit))
            .await
            .map_err(WorkflowStoreError::from)
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use svrkit_sqlite::SqlitePool;

    use super::*;
    use crate::pure::{
        ApprovalCommand, ApprovalPolicy, ApprovalStepMode, ApprovalStepSpec, TimeoutAction,
    };

    #[test]
    fn sqlite_workflow_persists_transitions_detects_version_conflict_and_finds_overdue() {
        let pool = SqlitePool::open_in_memory().expect("open");
        pool.migrate(&[workflow_schema_migration(1)])
            .expect("migrate");

        let t0 = EpochMs::from_millis(1_700_000_000_000);
        let policy = ApprovalPolicy::new(vec![
            ApprovalStepSpec::new("review", ApprovalStepMode::AnyOf, vec!["bob".to_owned()])
                .with_timeout(30_000, TimeoutAction::Expire),
        ]);
        let created =
            ApprovalInstance::start("wf-1", "po", "po-10", "alice", policy, t0).expect("start");

        pool.write_tx::<_, SqliteWorkflowError, _>(|tx| {
            SqliteWorkflowStore::create_instance(tx, &created)
        })
        .expect("create");

        let overdue_early = pool
            .read_tx::<_, SqliteWorkflowError, _>(|tx| {
                SqliteWorkflowStore::list_overdue_instance_ids(
                    tx,
                    EpochMs::from_millis(t0.as_millis() + 10_000),
                    10,
                )
            })
            .expect("overdue early");
        assert!(overdue_early.is_empty());

        let overdue_due = pool
            .read_tx::<_, SqliteWorkflowError, _>(|tx| {
                SqliteWorkflowStore::list_overdue_instance_ids(
                    tx,
                    EpochMs::from_millis(t0.as_millis() + 30_000),
                    10,
                )
            })
            .expect("overdue due");
        assert_eq!(overdue_due, vec!["wf-1"]);

        let loaded = pool
            .read_tx::<_, SqliteWorkflowError, _>(|tx| {
                SqliteWorkflowStore::load_instance(tx, "wf-1")
            })
            .expect("load")
            .expect("exists");

        let approved = loaded
            .apply(ApprovalCommand::Approve {
                actor_id: "bob".to_owned(),
                comment: Some("ok".to_owned()),
                now: EpochMs::from_millis(t0.as_millis() + 5_000),
            })
            .expect("approve");

        // Stale expected_version fails closed with VersionConflict.
        let conflict = pool.write_tx::<_, SqliteWorkflowError, _>(|tx| {
            SqliteWorkflowStore::commit_transition(tx, 99, &approved)
        });
        assert!(matches!(
            conflict,
            Err(SqliteWorkflowError::VersionConflict {
                expected_version: 99,
                ..
            })
        ));

        pool.write_tx::<_, SqliteWorkflowError, _>(|tx| {
            SqliteWorkflowStore::commit_transition(tx, loaded.version, &approved)
        })
        .expect("commit");

        let events = pool
            .read_tx::<_, SqliteWorkflowError, _>(|tx| SqliteWorkflowStore::list_events(tx, "wf-1"))
            .expect("events");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, ApprovalEventKind::Created);
        assert_eq!(events[1].kind, ApprovalEventKind::Approved);
    }

    #[cfg(feature = "testing")]
    #[tokio::test]
    async fn sqlite_workflow_pool_store_passes_shared_contract() {
        let pool = SqlitePool::open_in_memory().expect("pool");
        pool.migrate(&[workflow_schema_migration(1)])
            .expect("migrate");
        let store = SqliteWorkflowPoolStore::new(pool);
        crate::testing::contract::run_workflow_contract(&store)
            .await
            .expect("sqlite workflow store must pass shared contract");
    }
}

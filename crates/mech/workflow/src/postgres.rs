//! Schema-qualified PostgreSQL persistence adapter for [`crate::ApprovalInstance`]
//! snapshots and structured [`crate::ApprovalEvent`] audit trails.
//!
//! All SQL statements use schema-qualified tables (`"{schema}"."{table}"`) so operations work
//! cleanly under [`svrkit_postgres::PgPoolConfig::hardened`] (`search_path = pg_catalog`).

use svrkit_core::{ClassifyRetry, DataIntegrityError, EpochMs, RetryClass, contains_corrupt_fact};
use svrkit_postgres::sqlx::{self, PgPool, Postgres, Transaction};
use svrkit_postgres::{
    IdentifierError, PgTimestamp, QualifiedTable, classify_sqlx_error, validate_pg_identifier,
};

use crate::port::{WorkflowStore, WorkflowStoreError};

use crate::approval::{
    ApprovalEvent, ApprovalEventKind, ApprovalInstance, ApprovalStatus, ApprovalTransition,
};
pub use crate::approval::{WORKFLOW_EVENTS_TABLE, WORKFLOW_INSTANCES_TABLE};

type PgWorkflowEventRow = (
    i64,
    String,
    i32,
    Option<String>,
    Option<String>,
    PgTimestamp,
);

/// Protocol-agnostic errors returned by PostgreSQL workflow persistence operations.
#[derive(Debug, thiserror::Error)]
pub enum PgWorkflowError {
    #[error(
        "workflow instance `{instance_id}` version conflict (expected version {expected_version})"
    )]
    VersionConflict {
        instance_id: String,
        expected_version: u64,
    },
    #[error("corrupt workflow persistence row: {0}")]
    Corrupt(#[from] DataIntegrityError),
    #[error("PostgreSQL workflow error: {0}")]
    Database(#[from] sqlx::Error),
}

impl From<PgWorkflowError> for svrkit_core::ApplicationError {
    fn from(err: PgWorkflowError) -> Self {
        use svrkit_core::{ErrorKind, RetryClass};
        match err {
            PgWorkflowError::VersionConflict { .. } => {
                Self::conflict("WORKFLOW_VERSION_CONFLICT", err.to_string())
            }
            PgWorkflowError::Corrupt(fact) => Self::corrupt_fact(fact),
            PgWorkflowError::Database(raw) => match svrkit_postgres::classify_sqlx_error(&raw) {
                RetryClass::Transient => {
                    Self::unavailable("DATABASE_UNAVAILABLE", "Database temporarily unavailable")
                        .with_source(PgWorkflowError::Database(raw))
                }
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::new(ErrorKind::Internal, "DATABASE_ERROR", "Database error")
                        .with_source(PgWorkflowError::Database(raw))
                }
            },
        }
    }
}

impl ClassifyRetry for PgWorkflowError {
    fn retry_class(&self) -> RetryClass {
        if contains_corrupt_fact(self) {
            return RetryClass::Permanent;
        }
        match self {
            Self::VersionConflict { .. } => RetryClass::Transient,
            Self::Corrupt(_) => RetryClass::Permanent,
            Self::Database(err) => classify_sqlx_error(err),
        }
    }
}

/// Schema-qualified PostgreSQL workflow store operating within caller transactions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgWorkflowStore {
    schema: String,
    instances_table: QualifiedTable,
    events_table: QualifiedTable,
}

impl PgWorkflowStore {
    /// Constructs a workflow store using `{schema}.workflow_instances` and
    /// `{schema}.workflow_events`.
    pub fn new(schema: &str) -> Result<Self, IdentifierError> {
        validate_pg_identifier(schema)?;
        Ok(Self {
            schema: schema.to_owned(),
            instances_table: QualifiedTable::new(schema, WORKFLOW_INSTANCES_TABLE)?,
            events_table: QualifiedTable::new(schema, WORKFLOW_EVENTS_TABLE)?,
        })
    }

    fn quoted_instances(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.instances_table.schema(),
            self.instances_table.table()
        )
    }

    fn quoted_events(&self) -> String {
        format!(
            "\"{}\".\"{}\"",
            self.events_table.schema(),
            self.events_table.table()
        )
    }

    /// Generates explicit schema-qualified DDL for workflow instances and audit events.
    #[must_use]
    pub fn schema_ddl(&self) -> String {
        let inst = self.quoted_instances();
        let ev = self.quoted_events();
        let schema = &self.schema;
        format!(
            "\
CREATE TABLE IF NOT EXISTS {inst} (
    instance_id TEXT PRIMARY KEY,
    workflow_kind TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    initiator_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_step INTEGER NOT NULL CHECK (current_step >= 0),
    version BIGINT NOT NULL CHECK (version >= 1),
    state_json JSONB NOT NULL,
    deadline_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS \"idx_{schema}_workflow_instances_deadline\"
    ON {inst} (status, deadline_at)
    WHERE status = 'pending' AND deadline_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS {ev} (
    instance_id TEXT NOT NULL REFERENCES {inst}(instance_id) ON DELETE CASCADE,
    version BIGINT NOT NULL CHECK (version >= 1),
    event_kind TEXT NOT NULL,
    step_index INTEGER NOT NULL CHECK (step_index >= 0),
    actor_id TEXT,
    detail TEXT,
    occurred_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (instance_id, version)
);"
        )
    }

    /// Persists a newly created [`ApprovalTransition`] inside `tx`.
    pub async fn create_instance(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        created: &ApprovalTransition,
    ) -> Result<(), PgWorkflowError> {
        let inst = &created.next;
        let q = self.quoted_instances();
        let current_step = i32::try_from(inst.current_step).unwrap_or(i32::MAX);
        let version = i64::try_from(inst.version).unwrap_or(i64::MAX);
        let sql = format!(
            "INSERT INTO {q} (
                instance_id, workflow_kind, subject_id, initiator_id, status, current_step,
                version, state_json, deadline_at, created_at, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        );
        sqlx::query(&sql)
            .bind(&inst.instance_id)
            .bind(&inst.workflow_kind)
            .bind(&inst.subject_id)
            .bind(&inst.initiator_id)
            .bind(inst.status.as_str())
            .bind(current_step)
            .bind(version)
            .bind(sqlx::types::Json(inst))
            .bind(
                inst.step_deadline_at
                    .map(|ms| PgTimestamp::new(ms.to_micros())),
            )
            .bind(PgTimestamp::new(inst.created_at.to_micros()))
            .bind(PgTimestamp::new(inst.updated_at.to_micros()))
            .execute(&mut **tx)
            .await?;

        self.insert_event(tx, &created.event).await
    }

    /// Atomically persists an [`ApprovalTransition`] guarded by optimistic concurrency on
    /// `expected_version`.
    pub async fn commit_transition(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), PgWorkflowError> {
        let inst = &transition.next;
        let q = self.quoted_instances();
        let current_step = i32::try_from(inst.current_step).unwrap_or(i32::MAX);
        let new_version = i64::try_from(inst.version).unwrap_or(i64::MAX);
        let expected_v = i64::try_from(expected_version).unwrap_or(i64::MAX);

        let sql = format!(
            "UPDATE {q}
             SET status = $1,
                 current_step = $2,
                 version = $3,
                 state_json = $4,
                 deadline_at = $5,
                 updated_at = $6
             WHERE instance_id = $7 AND version = $8"
        );
        let res = sqlx::query(&sql)
            .bind(inst.status.as_str())
            .bind(current_step)
            .bind(new_version)
            .bind(sqlx::types::Json(inst))
            .bind(
                inst.step_deadline_at
                    .map(|ms| PgTimestamp::new(ms.to_micros())),
            )
            .bind(PgTimestamp::new(inst.updated_at.to_micros()))
            .bind(&inst.instance_id)
            .bind(expected_v)
            .execute(&mut **tx)
            .await?;

        if res.rows_affected() == 0 {
            return Err(PgWorkflowError::VersionConflict {
                instance_id: inst.instance_id.clone(),
                expected_version,
            });
        }

        self.insert_event(tx, &transition.event).await
    }

    /// Loads an [`ApprovalInstance`] by ID, failing closed on corrupt JSON or mismatched columns.
    pub async fn load_instance(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, PgWorkflowError> {
        let q = self.quoted_instances();
        let sql = format!("SELECT status, state_json, version FROM {q} WHERE instance_id = $1");
        let row: Option<(String, serde_json::Value, i64)> = sqlx::query_as(&sql)
            .bind(instance_id)
            .fetch_optional(&mut **tx)
            .await?;
        let Some((status_raw, state_json, version_raw)) = row else {
            return Ok(None);
        };
        let status = ApprovalStatus::parse(&status_raw).ok_or_else(|| {
            PgWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "status",
                "unrecognized approval status",
            ))
        })?;
        let version = u64::try_from(version_raw).map_err(|_| {
            PgWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "version",
                "negative version column",
            ))
        })?;
        let inst: ApprovalInstance = serde_json::from_value(state_json).map_err(|_| {
            PgWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "corrupt ApprovalInstance JSONB",
            ))
        })?;
        if inst.status != status || inst.version != version {
            return Err(PgWorkflowError::Corrupt(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "state_json",
                "indexed status/version diverged from state_json snapshot",
            )));
        }
        Ok(Some(inst))
    }

    /// Lists all persisted [`ApprovalEvent`] entries for `instance_id` in ascending version order.
    pub async fn list_events(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, PgWorkflowError> {
        let q = self.quoted_events();
        let sql = format!(
            "SELECT version, event_kind, step_index, actor_id, detail, occurred_at
             FROM {q}
             WHERE instance_id = $1
             ORDER BY version ASC"
        );
        let rows: Vec<PgWorkflowEventRow> = sqlx::query_as(&sql)
            .bind(instance_id)
            .fetch_all(&mut **tx)
            .await?;

        let mut events = Vec::with_capacity(rows.len());
        for (version_raw, kind_raw, step_raw, actor_id, detail, occurred_at) in rows {
            let version = u64::try_from(version_raw).map_err(|_| {
                PgWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "version",
                    "negative event version",
                ))
            })?;
            let kind = ApprovalEventKind::parse(&kind_raw).ok_or_else(|| {
                PgWorkflowError::Corrupt(DataIntegrityError::new(
                    WORKFLOW_EVENTS_TABLE,
                    "event_kind",
                    "unrecognized approval event kind",
                ))
            })?;
            let step_index = usize::try_from(step_raw).map_err(|_| {
                PgWorkflowError::Corrupt(DataIntegrityError::new(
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
                occurred_at: EpochMs::from_micros_trunc(occurred_at.into_inner()),
            });
        }
        Ok(events)
    }

    /// Lists up to `limit` pending workflow instance IDs whose step deadline is `<= now`.
    pub async fn list_overdue_instance_ids(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, PgWorkflowError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let q = self.quoted_instances();
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT instance_id FROM {q}
             WHERE status = 'pending'
               AND deadline_at IS NOT NULL
               AND deadline_at <= $1
             ORDER BY deadline_at ASC, instance_id ASC
             LIMIT $2"
        );
        let ids: Vec<String> = sqlx::query_scalar(&sql)
            .bind(PgTimestamp::new(now.to_micros()))
            .bind(limit_i64)
            .fetch_all(&mut **tx)
            .await?;
        Ok(ids)
    }

    async fn insert_event(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        event: &ApprovalEvent,
    ) -> Result<(), PgWorkflowError> {
        let q = self.quoted_events();
        let version = i64::try_from(event.version).unwrap_or(i64::MAX);
        let step_index = i32::try_from(event.step_index).unwrap_or(i32::MAX);
        let sql = format!(
            "INSERT INTO {q} (
                instance_id, version, event_kind, step_index, actor_id, detail, occurred_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7)"
        );
        sqlx::query(&sql)
            .bind(&event.instance_id)
            .bind(version)
            .bind(event.kind.as_str())
            .bind(step_index)
            .bind(&event.actor_id)
            .bind(&event.detail)
            .bind(PgTimestamp::new(event.occurred_at.to_micros()))
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
}

impl From<PgWorkflowError> for WorkflowStoreError {
    fn from(err: PgWorkflowError) -> Self {
        match err {
            PgWorkflowError::VersionConflict {
                instance_id,
                expected_version,
            } => Self::VersionConflict {
                instance_id,
                expected_version,
            },
            PgWorkflowError::Corrupt(fact) => Self::Corrupt(fact),
            PgWorkflowError::Database(raw) => match classify_sqlx_error(&raw) {
                RetryClass::Transient => Self::unavailable(raw.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(raw.to_string())
                }
            },
        }
    }
}

/// Pool-backed PostgreSQL workflow adapter implementing [`WorkflowStore`] with atomic
/// per-operation transactions.
#[derive(Debug, Clone)]
pub struct PgWorkflowPoolStore {
    pool: PgPool,
    store: PgWorkflowStore,
}

impl PgWorkflowPoolStore {
    /// Wraps `pool` and schema-qualified `store` for atomic [`WorkflowStore`] operations.
    #[must_use]
    pub const fn new(pool: PgPool, store: PgWorkflowStore) -> Self {
        Self { pool, store }
    }
}

impl WorkflowStore for PgWorkflowPoolStore {
    async fn create_instance(
        &self,
        created: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgWorkflowError::Database)?;
        self.store.create_instance(&mut tx, created).await?;
        tx.commit().await.map_err(PgWorkflowError::Database)?;
        Ok(())
    }

    async fn commit_transition(
        &self,
        expected_version: u64,
        transition: &ApprovalTransition,
    ) -> Result<(), WorkflowStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgWorkflowError::Database)?;
        self.store
            .commit_transition(&mut tx, expected_version, transition)
            .await?;
        tx.commit().await.map_err(PgWorkflowError::Database)?;
        Ok(())
    }

    async fn load_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<ApprovalInstance>, WorkflowStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgWorkflowError::Database)?;
        let out = self.store.load_instance(&mut tx, instance_id).await?;
        tx.commit().await.map_err(PgWorkflowError::Database)?;
        Ok(out)
    }

    async fn list_events(
        &self,
        instance_id: &str,
    ) -> Result<Vec<ApprovalEvent>, WorkflowStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgWorkflowError::Database)?;
        let out = self.store.list_events(&mut tx, instance_id).await?;
        tx.commit().await.map_err(PgWorkflowError::Database)?;
        Ok(out)
    }

    async fn list_overdue_instance_ids(
        &self,
        now: EpochMs,
        limit: usize,
    ) -> Result<Vec<String>, WorkflowStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgWorkflowError::Database)?;
        let out = self
            .store
            .list_overdue_instance_ids(&mut tx, now, limit)
            .await?;
        tx.commit().await.map_err(PgWorkflowError::Database)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pg_workflow_schema_ddl_is_schema_qualified() {
        let store = PgWorkflowStore::new("app").expect("store");
        let ddl = store.schema_ddl();
        assert!(ddl.contains("\"app\".\"workflow_instances\""));
        assert!(ddl.contains("\"app\".\"workflow_events\""));
        assert!(ddl.contains("idx_app_workflow_instances_deadline"));
    }
}

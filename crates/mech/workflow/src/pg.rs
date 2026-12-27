//! Normalized PostgreSQL persistence for `svrkit-workflow` built as a blanket extension
//! ([`PgWorkflowTxExt`]) over [`svrkit_pg::PgTxEnv`].
//!
//! All SQL statements strictly qualify table names with `"{schema}".<table>` so they execute
//! safely under `CatalogOnly` (`SET search_path = pg_catalog`).

use sqlx::types::Json as SqlxJson;
use svrkit_core::{
    ApplicationError, CommitPhase, CursorError, CursorPage, DataIntegrityError, PageLimit,
    RetryClass, SafeDiagnosticError, decode_optional_bounded_json_cursor,
    encode_bounded_json_cursor,
};
use svrkit_pg::{PgError, PgMigration, PgSchema, PgTimestamptz, PgTxEnv};
use uuid::Uuid;

use crate::approval::{
    ApprovalCommand, ApprovalDecisionKind, ApprovalError, ApprovalEvent, ApprovalEventCursor,
    ApprovalEventKind, ApprovalInstance, ApprovalPolicy, ApprovalStatus, PendingApprovalRow,
    PendingApprovalSummary, PersistedApprovalEvent, ReconstructedInstanceFields, RecordedApproval,
    SubjectBinding, WORKFLOW_ACTIVE_APPROVERS_TABLE, WORKFLOW_EVENTS_TABLE,
    WORKFLOW_INSTANCES_TABLE,
};

/// Errors produced by [`PgWorkflowRepo`] operations.
#[derive(Debug, thiserror::Error)]
pub enum WorkflowPgError {
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("approval workflow instance `{instance_id}` not found")]
    NotFound { instance_id: Uuid },
    #[error("optimistic concurrency version conflict on `{instance_id}` (expected {expected})")]
    VersionConflict { instance_id: Uuid, expected: u64 },
    #[error("invalid workflow event pagination cursor: {0}")]
    InvalidCursor(#[from] CursorError),
    #[error(transparent)]
    Pg(#[from] PgError),
}

impl SafeDiagnosticError for WorkflowPgError {
    fn retry_class(&self, phase: CommitPhase) -> RetryClass {
        match self {
            Self::Pg(pg) => pg.retry_class(phase),
            Self::Approval(_)
            | Self::NotFound { .. }
            | Self::VersionConflict { .. }
            | Self::InvalidCursor(_) => RetryClass::Permanent,
        }
    }
}

impl From<WorkflowPgError> for ApplicationError {
    fn from(err: WorkflowPgError) -> Self {
        match err {
            WorkflowPgError::Approval(e) => e.into(),
            WorkflowPgError::NotFound { instance_id } => Self::not_found(
                "WORKFLOW_NOT_FOUND",
                format!("Workflow instance {instance_id} not found"),
            ),
            WorkflowPgError::VersionConflict { .. } => Self::conflict(
                "WORKFLOW_VERSION_CONFLICT",
                "Workflow instance was modified concurrently",
            ),
            WorkflowPgError::InvalidCursor(_) => {
                Self::bad_request("INVALID_CURSOR", "Pagination cursor is invalid")
            }
            WorkflowPgError::Pg(pg) => pg.into(),
        }
    }
}

/// Generates the normalized, schema-qualified PostgreSQL DDL for `svrkit-workflow`:
/// - `"{schema}".workflow_instances` (native `UUID`, `TIMESTAMPTZ`, `JSONB`, `INTEGER`, `BIGINT`,
///   `BOOLEAN`, SQL `CHECK` constraints — zero opaque `state_json TEXT`)
/// - `"{schema}".workflow_active_approvers` (indexed by `(approver_id, instance_id)`)
/// - `"{schema}".workflow_events` (append-only versioned audit log with `JSONB` detail)
pub fn workflow_schema_ddl(schema: &PgSchema) -> Result<String, PgError> {
    let instances = schema.qualify_table(WORKFLOW_INSTANCES_TABLE)?;
    let approvers = schema.qualify_table(WORKFLOW_ACTIVE_APPROVERS_TABLE)?;
    let events = schema.qualify_table(WORKFLOW_EVENTS_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {instances} (\
            instance_id UUID PRIMARY KEY, \
            workflow_kind TEXT NOT NULL, \
            subject_id TEXT NOT NULL, \
            subject_version BIGINT NOT NULL CHECK (subject_version >= 0), \
            content_sha256 TEXT NOT NULL CHECK (pg_catalog.char_length(content_sha256) = 64), \
            initiator_id TEXT NOT NULL, \
            status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'expired')), \
            current_step INTEGER NOT NULL CHECK (current_step >= 0), \
            step_round INTEGER NOT NULL CHECK (step_round >= 0), \
            quorum INTEGER NOT NULL CHECK (quorum >= 1), \
            allow_self_approval BOOLEAN NOT NULL, \
            policy_json JSONB NOT NULL, \
            version BIGINT NOT NULL CHECK (version >= 1), \
            step_entered_at TIMESTAMPTZ NOT NULL, \
            step_deadline_at TIMESTAMPTZ, \
            created_at TIMESTAMPTZ NOT NULL, \
            updated_at TIMESTAMPTZ NOT NULL\
        );\n\
        CREATE TABLE IF NOT EXISTS {approvers} (\
            instance_id UUID NOT NULL REFERENCES {instances}(instance_id) ON DELETE CASCADE, \
            step_index INTEGER NOT NULL CHECK (step_index >= 0), \
            step_round INTEGER NOT NULL CHECK (step_round >= 0), \
            approver_id TEXT NOT NULL, \
            PRIMARY KEY (instance_id, step_index, step_round, approver_id)\
        );\n\
        CREATE INDEX IF NOT EXISTS idx_workflow_active_approvers_lookup \
            ON {approvers} (approver_id, instance_id);\n\
        CREATE TABLE IF NOT EXISTS {events} (\
            instance_id UUID NOT NULL REFERENCES {instances}(instance_id) ON DELETE CASCADE, \
            version BIGINT NOT NULL CHECK (version >= 1), \
            step_index INTEGER NOT NULL CHECK (step_index >= 0), \
            step_round INTEGER NOT NULL CHECK (step_round >= 0), \
            event_kind TEXT NOT NULL CHECK (event_kind IN ('created', 'step_approved', 'step_advanced', 'approved', 'rejected', 'withdrawn', 'delegated', 'escalated', 'expired')), \
            actor_id TEXT, \
            detail JSONB, \
            occurred_at TIMESTAMPTZ NOT NULL, \
            PRIMARY KEY (instance_id, version)\
        );"
    ))
}

/// Returns the schema-qualified [`PgMigration`] creating normalized `svrkit-workflow` tables.
pub fn workflow_migration(schema: &PgSchema, version: i64) -> Result<PgMigration, PgError> {
    let ddl = workflow_schema_ddl(schema)?;
    Ok(PgMigration::namespaced(
        "svrkit_workflow",
        version,
        "svrkit_workflow_v1",
        ddl,
    ))
}

/// Blanket PostgreSQL extension trait adding `tx.workflow()` to every [`PgTxEnv`] implementation.
pub trait PgWorkflowTxExt: PgTxEnv {
    /// Returns a scoped repository handle borrowing this transaction environment.
    fn workflow(&mut self) -> PgWorkflowRepo<'_, Self> {
        PgWorkflowRepo { env: self }
    }
}

impl<T: PgTxEnv + ?Sized> PgWorkflowTxExt for T {}

/// Transaction-scoped PostgreSQL repository for approval workflow instances and events.
pub struct PgWorkflowRepo<'a, E: PgTxEnv + ?Sized> {
    env: &'a mut E,
}

type InstanceRow = (
    Uuid,
    String,
    String,
    i64,
    String,
    String,
    String,
    i32,
    i32,
    SqlxJson<ApprovalPolicy>,
    i64,
    PgTimestamptz,
    Option<PgTimestamptz>,
    PgTimestamptz,
    PgTimestamptz,
);

type EventRow = (
    Uuid,
    i64,
    i32,
    i32,
    String,
    Option<String>,
    Option<SqlxJson<serde_json::Value>>,
    PgTimestamptz,
);

type PendingRow = (
    Uuid,
    String,
    String,
    i64,
    String,
    i32,
    i32,
    i64,
    Option<PgTimestamptz>,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgWorkflowRepo<'_, E> {
    /// Starts and persists a new approval workflow instance inside the active transaction,
    /// generating a UUIDv7 `instance_id` via `PgTxEnv::id_generator` and timestamp via
    /// `PgTxEnv::clock`.
    pub async fn create_instance(
        &mut self,
        workflow_kind: impl Into<String>,
        subject_id: impl Into<String>,
        subject: SubjectBinding,
        initiator_id: impl Into<String>,
        policy: ApprovalPolicy,
    ) -> Result<crate::approval::ApprovalTransition, WorkflowPgError> {
        let now = self.env.clock().now_ms();
        let instance_id = self.env.id_generator().next_uuid_v7(now);
        let transition = ApprovalInstance::start(
            instance_id,
            workflow_kind,
            subject_id,
            subject,
            initiator_id,
            policy,
            now,
        )?;

        let schema = self.env.default_schema().clone();
        let instances_tbl = schema
            .qualify_table(WORKFLOW_INSTANCES_TABLE)
            .map_err(PgError::from)?;
        let inst = transition.next();

        let subject_version = i64::try_from(inst.subject_version()).map_err(|_| {
            PgError::InvalidConfig("subject_version exceeds PostgreSQL BIGINT".to_owned())
        })?;
        let current_step = i32::try_from(inst.current_step()).map_err(|_| {
            PgError::InvalidConfig("current_step exceeds PostgreSQL INTEGER".to_owned())
        })?;
        let step_round = i32::try_from(inst.step_round()).map_err(|_| {
            PgError::InvalidConfig("step_round exceeds PostgreSQL INTEGER".to_owned())
        })?;
        let quorum = i32::try_from(inst.current_step_quorum())
            .map_err(|_| PgError::InvalidConfig("quorum exceeds PostgreSQL INTEGER".to_owned()))?;
        let version = i64::try_from(inst.version())
            .map_err(|_| PgError::InvalidConfig("version exceeds PostgreSQL BIGINT".to_owned()))?;

        let insert_inst_sql = format!(
            "INSERT INTO {instances_tbl} (\
                instance_id, workflow_kind, subject_id, subject_version, content_sha256, \
                initiator_id, status, current_step, step_round, quorum, allow_self_approval, \
                policy_json, version, step_entered_at, step_deadline_at, created_at, updated_at\
            ) VALUES (\
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17\
            )"
        );
        sqlx::query(&insert_inst_sql)
            .bind(inst.instance_id())
            .bind(inst.workflow_kind())
            .bind(inst.subject_id())
            .bind(subject_version)
            .bind(inst.content_sha256())
            .bind(inst.initiator_id())
            .bind(inst.status().as_str())
            .bind(current_step)
            .bind(step_round)
            .bind(quorum)
            .bind(inst.policy().allow_self_approval())
            .bind(SqlxJson(inst.policy().clone()))
            .bind(version)
            .bind(PgTimestamptz::from_epoch_ms(inst.step_entered_at()))
            .bind(inst.step_deadline_at().map(PgTimestamptz::from_epoch_ms))
            .bind(PgTimestamptz::from_epoch_ms(inst.created_at()))
            .bind(PgTimestamptz::from_epoch_ms(inst.updated_at()))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        sync_active_approvers(self.env.conn(), &schema, inst).await?;
        append_event(self.env.conn(), &schema, transition.event()).await?;
        Ok(transition)
    }

    /// Loads and reconstructs a normalized [`ApprovalInstance`] from PostgreSQL.
    pub async fn load_instance(
        &mut self,
        instance_id: Uuid,
    ) -> Result<Option<ApprovalInstance>, WorkflowPgError> {
        let schema = self.env.default_schema().clone();
        let instances_tbl = schema
            .qualify_table(WORKFLOW_INSTANCES_TABLE)
            .map_err(PgError::from)?;
        let approvers_tbl = schema
            .qualify_table(WORKFLOW_ACTIVE_APPROVERS_TABLE)
            .map_err(PgError::from)?;
        let events_tbl = schema
            .qualify_table(WORKFLOW_EVENTS_TABLE)
            .map_err(PgError::from)?;

        let select_inst_sql = format!(
            "SELECT \
                instance_id, workflow_kind, subject_id, subject_version, content_sha256, \
                initiator_id, status, current_step, step_round, policy_json, version, \
                step_entered_at, step_deadline_at, created_at, updated_at \
             FROM {instances_tbl} \
             WHERE instance_id = $1"
        );
        let row: Option<InstanceRow> = sqlx::query_as(&select_inst_sql)
            .bind(instance_id)
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let Some((
            id,
            workflow_kind,
            subject_id,
            subject_version_raw,
            content_sha256,
            initiator_id,
            status_raw,
            current_step_raw,
            step_round_raw,
            SqlxJson(policy),
            version_raw,
            step_entered_at,
            step_deadline_at,
            created_at,
            updated_at,
        )) = row
        else {
            return Ok(None);
        };

        let status = ApprovalStatus::parse(&status_raw).ok_or_else(|| {
            PgError::DataIntegrity(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "status",
                format!("unknown persisted status `{status_raw}`"),
            ))
        })?;
        let subject_version = u64::try_from(subject_version_raw).map_err(|_| {
            PgError::DataIntegrity(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "subject_version",
                "negative persisted subject_version",
            ))
        })?;
        let current_step = usize::try_from(current_step_raw).map_err(|_| {
            PgError::DataIntegrity(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "current_step",
                "negative persisted current_step",
            ))
        })?;
        let step_round = u32::try_from(step_round_raw).map_err(|_| {
            PgError::DataIntegrity(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "step_round",
                "negative persisted step_round",
            ))
        })?;
        let version = u64::try_from(version_raw).map_err(|_| {
            PgError::DataIntegrity(DataIntegrityError::new(
                WORKFLOW_INSTANCES_TABLE,
                "version",
                "invalid persisted version",
            ))
        })?;

        let select_approvers_sql = format!(
            "SELECT approver_id \
             FROM {approvers_tbl} \
             WHERE instance_id = $1 AND step_index = $2 AND step_round = $3 \
             ORDER BY approver_id ASC"
        );
        let active_approvers: Vec<String> = sqlx::query_scalar(&select_approvers_sql)
            .bind(id)
            .bind(current_step_raw)
            .bind(step_round_raw)
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let select_events_sql = format!(
            "SELECT instance_id, version, step_index, step_round, event_kind, actor_id, detail, occurred_at \
             FROM {events_tbl} \
             WHERE instance_id = $1 \
             ORDER BY version ASC"
        );
        let event_rows: Vec<EventRow> = sqlx::query_as(&select_events_sql)
            .bind(id)
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let mut records = Vec::new();
        for ev_row in event_rows {
            let ev = decode_event_row(ev_row)?;
            if let Some(actor) = ev.actor_id() {
                let decision = match ev.kind() {
                    ApprovalEventKind::StepApproved
                    | ApprovalEventKind::StepAdvanced
                    | ApprovalEventKind::Approved => Some(ApprovalDecisionKind::Approved),
                    ApprovalEventKind::Rejected => Some(ApprovalDecisionKind::Rejected),
                    _ => None,
                };
                if let Some(decision) = decision {
                    records.push(RecordedApproval::new(
                        ev.step_index(),
                        ev.step_round(),
                        actor.to_owned(),
                        decision,
                        ev.detail().map(str::to_owned),
                        ev.occurred_at(),
                    ));
                }
            }
        }

        Ok(Some(ApprovalInstance::from_reconstructed(
            ReconstructedInstanceFields {
                instance_id: id,
                workflow_kind,
                subject_id,
                subject_version,
                content_sha256,
                initiator_id,
                status,
                current_step,
                step_round,
                version,
                policy,
                active_approvers,
                step_entered_at: step_entered_at.as_epoch_ms(),
                step_deadline_at: step_deadline_at.map(PgTimestamptz::as_epoch_ms),
                records,
                created_at: created_at.as_epoch_ms(),
                updated_at: updated_at.as_epoch_ms(),
            },
        )))
    }

    /// Applies an [`ApprovalCommand`] with optimistic concurrency control (`expected_version`)
    /// and atomically updates `workflow_instances`, `workflow_active_approvers`, and
    /// `workflow_events`.
    pub async fn submit_decision(
        &mut self,
        instance_id: Uuid,
        expected_version: u64,
        command: ApprovalCommand,
    ) -> Result<crate::approval::ApprovalTransition, WorkflowPgError> {
        let Some(current) = self.load_instance(instance_id).await? else {
            return Err(WorkflowPgError::NotFound { instance_id });
        };
        if current.version() != expected_version {
            return Err(WorkflowPgError::VersionConflict {
                instance_id,
                expected: expected_version,
            });
        }

        let transition = current.apply(command)?;
        let next = transition.next();
        let schema = self.env.default_schema().clone();
        let instances_tbl = schema
            .qualify_table(WORKFLOW_INSTANCES_TABLE)
            .map_err(PgError::from)?;

        let expected_v = i64::try_from(expected_version).map_err(|_| {
            PgError::InvalidConfig("expected_version exceeds PostgreSQL BIGINT".to_owned())
        })?;
        let next_v = i64::try_from(next.version()).map_err(|_| {
            PgError::InvalidConfig("next version exceeds PostgreSQL BIGINT".to_owned())
        })?;
        let next_step = i32::try_from(next.current_step()).map_err(|_| {
            PgError::InvalidConfig("current_step exceeds PostgreSQL INTEGER".to_owned())
        })?;
        let next_round = i32::try_from(next.step_round()).map_err(|_| {
            PgError::InvalidConfig("step_round exceeds PostgreSQL INTEGER".to_owned())
        })?;
        let next_quorum = i32::try_from(next.current_step_quorum())
            .map_err(|_| PgError::InvalidConfig("quorum exceeds PostgreSQL INTEGER".to_owned()))?;

        let update_sql = format!(
            "UPDATE {instances_tbl} \
             SET status = $1, current_step = $2, step_round = $3, quorum = $4, \
                 version = $5, step_entered_at = $6, step_deadline_at = $7, updated_at = $8 \
             WHERE instance_id = $9 AND version = $10"
        );
        let res = sqlx::query(&update_sql)
            .bind(next.status().as_str())
            .bind(next_step)
            .bind(next_round)
            .bind(next_quorum)
            .bind(next_v)
            .bind(PgTimestamptz::from_epoch_ms(next.step_entered_at()))
            .bind(next.step_deadline_at().map(PgTimestamptz::from_epoch_ms))
            .bind(PgTimestamptz::from_epoch_ms(next.updated_at()))
            .bind(instance_id)
            .bind(expected_v)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        if res.rows_affected() != 1 {
            return Err(WorkflowPgError::VersionConflict {
                instance_id,
                expected: expected_version,
            });
        }

        sync_active_approvers(self.env.conn(), &schema, next).await?;
        append_event(self.env.conn(), &schema, transition.event()).await?;
        Ok(transition)
    }

    /// Evaluates a step deadline timeout using `PgTxEnv::clock()` and persists the transition.
    pub async fn apply_timeout(
        &mut self,
        instance_id: Uuid,
        expected_version: u64,
    ) -> Result<crate::approval::ApprovalTransition, WorkflowPgError> {
        let now = self.env.clock().now_ms();
        self.submit_decision(
            instance_id,
            expected_version,
            ApprovalCommand::EvaluateTimeout { now },
        )
        .await
    }

    /// Lists pending approval instances awaiting `approver_id` via the indexed
    /// `"{schema}".workflow_active_approvers` table.
    pub async fn list_pending_for_approver(
        &mut self,
        approver_id: &str,
        limit: PageLimit,
    ) -> Result<Vec<PendingApprovalSummary>, WorkflowPgError> {
        let schema = self.env.default_schema().clone();
        let instances_tbl = schema
            .qualify_table(WORKFLOW_INSTANCES_TABLE)
            .map_err(PgError::from)?;
        let approvers_tbl = schema
            .qualify_table(WORKFLOW_ACTIVE_APPROVERS_TABLE)
            .map_err(PgError::from)?;

        let sql = format!(
            "SELECT \
                i.instance_id, i.workflow_kind, i.subject_id, i.subject_version, \
                i.initiator_id, i.current_step, i.step_round, i.version, \
                i.step_deadline_at, i.created_at \
             FROM {approvers_tbl} a \
             JOIN {instances_tbl} i \
               ON i.instance_id = a.instance_id \
              AND i.current_step = a.step_index \
              AND i.step_round = a.step_round \
             WHERE a.approver_id = $1 AND i.status = 'pending' \
             ORDER BY i.created_at ASC, i.instance_id ASC \
             LIMIT $2"
        );
        let rows: Vec<PendingRow> = sqlx::query_as(&sql)
            .bind(approver_id)
            .bind(i64::from(limit))
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            instance_id,
            workflow_kind,
            subject_id,
            subject_version_raw,
            initiator_id,
            current_step_raw,
            step_round_raw,
            version_raw,
            step_deadline_at,
            created_at,
        ) in rows
        {
            out.push(PendingApprovalSummary::from_row(PendingApprovalRow {
                instance_id,
                workflow_kind,
                subject_id,
                subject_version: u64::try_from(subject_version_raw).unwrap_or(0),
                initiator_id,
                current_step: usize::try_from(current_step_raw).unwrap_or(0),
                step_round: u32::try_from(step_round_raw).unwrap_or(0),
                version: u64::try_from(version_raw).unwrap_or(1),
                step_deadline_at: step_deadline_at.map(PgTimestamptz::as_epoch_ms),
                created_at: created_at.as_epoch_ms(),
            }));
        }
        Ok(out)
    }

    /// Returns a bounded, cursor-paginated slice of [`ApprovalEvent`]s for `instance_id`.
    pub async fn list_events_page(
        &mut self,
        instance_id: Uuid,
        cursor: Option<&str>,
        limit: PageLimit,
    ) -> Result<CursorPage<ApprovalEvent, String>, WorkflowPgError> {
        const MAX_EVENT_CURSOR_BYTES: usize = 256;
        let decoded: Option<ApprovalEventCursor> =
            decode_optional_bounded_json_cursor(cursor, MAX_EVENT_CURSOR_BYTES)?;
        let after_version = decoded.map_or(0_i64, |c| {
            i64::try_from(c.after_version()).unwrap_or(i64::MAX)
        });
        let fetch_limit = i64::from(limit).saturating_add(1);

        let schema = self.env.default_schema().clone();
        let events_tbl = schema
            .qualify_table(WORKFLOW_EVENTS_TABLE)
            .map_err(PgError::from)?;

        let sql = format!(
            "SELECT instance_id, version, step_index, step_round, event_kind, actor_id, detail, occurred_at \
             FROM {events_tbl} \
             WHERE instance_id = $1 AND version > $2 \
             ORDER BY version ASC \
             LIMIT $3"
        );
        let rows: Vec<EventRow> = sqlx::query_as(&sql)
            .bind(instance_id)
            .bind(after_version)
            .bind(fetch_limit)
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let page_size = limit.get();
        let has_more = rows.len() > page_size;
        let mut items = Vec::with_capacity(rows.len().min(page_size));
        for row in rows.into_iter().take(page_size) {
            items.push(decode_event_row(row)?);
        }

        let next_cursor = if has_more {
            items
                .last()
                .map(|last| {
                    encode_bounded_json_cursor(
                        &ApprovalEventCursor::new(last.version()),
                        MAX_EVENT_CURSOR_BYTES,
                    )
                })
                .transpose()?
        } else {
            None
        };

        Ok(CursorPage::new(items, next_cursor))
    }
}

async fn sync_active_approvers(
    conn: &mut sqlx::PgConnection,
    schema: &PgSchema,
    instance: &ApprovalInstance,
) -> Result<(), PgError> {
    let approvers_tbl = schema.qualify_table(WORKFLOW_ACTIVE_APPROVERS_TABLE)?;
    let delete_sql = format!("DELETE FROM {approvers_tbl} WHERE instance_id = $1");
    sqlx::query(&delete_sql)
        .bind(instance.instance_id())
        .execute(&mut *conn)
        .await?;

    if instance.status().is_terminal() {
        return Ok(());
    }

    let step_idx = i32::try_from(instance.current_step())
        .map_err(|_| PgError::InvalidConfig("current_step exceeds INTEGER".to_owned()))?;
    let step_round = i32::try_from(instance.step_round())
        .map_err(|_| PgError::InvalidConfig("step_round exceeds INTEGER".to_owned()))?;
    let insert_sql = format!(
        "INSERT INTO {approvers_tbl} (instance_id, step_index, step_round, approver_id) \
         VALUES ($1, $2, $3, $4)"
    );
    for approver in instance.active_approvers() {
        sqlx::query(&insert_sql)
            .bind(instance.instance_id())
            .bind(step_idx)
            .bind(step_round)
            .bind(approver)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

async fn append_event(
    conn: &mut sqlx::PgConnection,
    schema: &PgSchema,
    event: &ApprovalEvent,
) -> Result<(), PgError> {
    let events_tbl = schema.qualify_table(WORKFLOW_EVENTS_TABLE)?;
    let version = i64::try_from(event.version())
        .map_err(|_| PgError::InvalidConfig("event version exceeds BIGINT".to_owned()))?;
    let step_idx = i32::try_from(event.step_index())
        .map_err(|_| PgError::InvalidConfig("step_index exceeds INTEGER".to_owned()))?;
    let step_round = i32::try_from(event.step_round())
        .map_err(|_| PgError::InvalidConfig("step_round exceeds INTEGER".to_owned()))?;
    let detail_json = event
        .detail()
        .map(|d| SqlxJson(serde_json::Value::String(d.to_owned())));

    let insert_sql = format!(
        "INSERT INTO {events_tbl} \
            (instance_id, version, step_index, step_round, event_kind, actor_id, detail, occurred_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
    );
    sqlx::query(&insert_sql)
        .bind(event.instance_id())
        .bind(version)
        .bind(step_idx)
        .bind(step_round)
        .bind(event.kind().as_str())
        .bind(event.actor_id())
        .bind(detail_json)
        .bind(PgTimestamptz::from_epoch_ms(event.occurred_at()))
        .execute(conn)
        .await?;
    Ok(())
}

fn decode_event_row(row: EventRow) -> Result<ApprovalEvent, PgError> {
    let (
        instance_id,
        version_raw,
        step_index_raw,
        step_round_raw,
        kind_raw,
        actor_id,
        detail_json,
        occurred_at,
    ) = row;
    let version = u64::try_from(version_raw).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            WORKFLOW_EVENTS_TABLE,
            "version",
            "invalid event version",
        ))
    })?;
    let step_index = usize::try_from(step_index_raw).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            WORKFLOW_EVENTS_TABLE,
            "step_index",
            "negative step_index",
        ))
    })?;
    let step_round = u32::try_from(step_round_raw).map_err(|_| {
        PgError::DataIntegrity(DataIntegrityError::new(
            WORKFLOW_EVENTS_TABLE,
            "step_round",
            "negative step_round",
        ))
    })?;
    let kind = ApprovalEventKind::parse(&kind_raw).ok_or_else(|| {
        PgError::DataIntegrity(DataIntegrityError::new(
            WORKFLOW_EVENTS_TABLE,
            "event_kind",
            format!("unknown persisted event_kind `{kind_raw}`"),
        ))
    })?;
    let detail = detail_json.and_then(|SqlxJson(v)| match v {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Null => None,
        other => Some(other.to_string()),
    });

    Ok(ApprovalEvent::from_persisted(PersistedApprovalEvent {
        instance_id,
        version,
        kind,
        step_index,
        step_round,
        actor_id,
        detail,
        occurred_at: occurred_at.as_epoch_ms(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_ddl_is_normalized_and_schema_qualified() -> Result<(), Box<dyn std::error::Error>> {
        let schema = PgSchema::parse("app")?;
        let ddl = workflow_schema_ddl(&schema)?;
        assert!(ddl.contains("\"app\".\"workflow_instances\""));
        assert!(ddl.contains("\"app\".\"workflow_active_approvers\""));
        assert!(ddl.contains("\"app\".\"workflow_events\""));
        assert!(ddl.contains("instance_id UUID PRIMARY KEY"));
        assert!(ddl.contains("TIMESTAMPTZ"));
        assert!(ddl.contains("JSONB"));
        assert!(!ddl.contains("state_json"));
        Ok(())
    }
}

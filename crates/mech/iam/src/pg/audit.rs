//! Native PostgreSQL persistence and queries for UUIDv7-keyed authorization and account audit
//! events (`"{schema}".iam_authz_audit_events` and `"{schema}".iam_account_audit_events`).

use svrkit_core::DataIntegrityError;
use svrkit_pg::{PgError, PgTimestamptz, PgTxEnv};
use uuid::Uuid;

use crate::audit::{AuthzAuditEvent, AuthzAuditEventId, AuthzAuditRecord, AuthzOutcome};
use crate::identity::account::{AccountAuditEvent, AccountAuditKind, AccountStatus};
use crate::pg::ddl::{IAM_ACCOUNT_AUDIT_EVENTS_TABLE, IAM_AUTHZ_AUDIT_EVENTS_TABLE};
use crate::pg::{IamPgError, PgIamRepo};
use crate::principal::PrincipalId;

type AuthzAuditRow = (
    Uuid,
    String,
    String,
    String,
    Option<String>,
    String,
    bool,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    PgTimestamptz,
);

type AccountAuditRow = (
    Uuid,
    String,
    String,
    i64,
    i64,
    i64,
    String,
    Option<PgTimestamptz>,
    bool,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgIamRepo<'_, E> {
    /// Persists an [`AuthzAuditEvent`] (UUIDv7 PK) inside the active transaction.
    pub async fn record_authz_event(&mut self, event: &AuthzAuditEvent) -> Result<(), IamPgError> {
        let audit_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_AUTHZ_AUDIT_EVENTS_TABLE)?;
        let rec = event.record();
        let sql = format!(
            "INSERT INTO {audit_tbl} (\
                event_id, actor_id, actor_source, target_scope_kind, target_scope_id, \
                action, allowed, deny_reason_code, delegation_id, delegator_id, \
                execution_id, task_name, correlation_id, oauth_constrained, occurred_at\
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
        );
        sqlx::query(&sql)
            .bind(event.event_id().as_uuid())
            .bind(rec.actor_id())
            .bind(rec.actor_source())
            .bind(rec.target_scope_kind())
            .bind(rec.target_scope_id())
            .bind(rec.action())
            .bind(rec.outcome().is_allowed())
            .bind(rec.outcome().deny_reason_code())
            .bind(rec.delegation_id())
            .bind(rec.delegator_id())
            .bind(rec.execution_id())
            .bind(rec.task_name())
            .bind(rec.correlation_id())
            .bind(rec.is_oauth_constrained())
            .bind(PgTimestamptz::from_epoch_ms(rec.occurred_at()))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(())
    }

    /// Generates a collision-free UUIDv7 [`AuthzAuditEvent`] from `record` via
    /// `PgTxEnv::id_generator`, persists it in the active transaction, and returns it.
    pub async fn record_authz_record(
        &mut self,
        record: AuthzAuditRecord,
    ) -> Result<AuthzAuditEvent, IamPgError> {
        let event = AuthzAuditEvent::generate(self.env.id_generator(), record);
        self.record_authz_event(&event).await?;
        Ok(event)
    }

    /// Lists authorization audit events ordered newest-first, optionally filtered by `actor_id`.
    pub async fn list_authz_events(
        &mut self,
        actor_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuthzAuditEvent>, IamPgError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let audit_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_AUTHZ_AUDIT_EVENTS_TABLE)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);

        let rows: Vec<AuthzAuditRow> = match actor_id {
            Some(actor) => {
                let sql = format!(
                    "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, \
                            action, allowed, deny_reason_code, delegation_id, delegator_id, \
                            execution_id, task_name, correlation_id, oauth_constrained, occurred_at \
                     FROM {audit_tbl} \
                     WHERE actor_id = $1 \
                     ORDER BY occurred_at DESC, event_id DESC \
                     LIMIT $2"
                );
                sqlx::query_as(&sql)
                    .bind(actor)
                    .bind(limit_i64)
                    .fetch_all(self.env.conn())
                    .await
                    .map_err(PgError::Database)?
            }
            None => {
                let sql = format!(
                    "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, \
                            action, allowed, deny_reason_code, delegation_id, delegator_id, \
                            execution_id, task_name, correlation_id, oauth_constrained, occurred_at \
                     FROM {audit_tbl} \
                     ORDER BY occurred_at DESC, event_id DESC \
                     LIMIT $1"
                );
                sqlx::query_as(&sql)
                    .bind(limit_i64)
                    .fetch_all(self.env.conn())
                    .await
                    .map_err(PgError::Database)?
            }
        };

        rows.into_iter().map(decode_authz_row).collect()
    }

    /// Lists persisted account lifecycle audit events for `principal_id` ordered newest-first.
    pub async fn list_account_audit_events(
        &mut self,
        principal_id: &PrincipalId,
        limit: usize,
    ) -> Result<Vec<(Uuid, AccountAuditEvent)>, IamPgError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let audit_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_ACCOUNT_AUDIT_EVENTS_TABLE)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql = format!(
            "SELECT event_id, principal_id, event_kind, previous_version, new_version, \
                    auth_version, status, revocation_watermark, invalidate_sessions, occurred_at \
             FROM {audit_tbl} \
             WHERE principal_id = $1 \
             ORDER BY new_version DESC, event_id DESC \
             LIMIT $2"
        );
        let rows: Vec<AccountAuditRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .bind(limit_i64)
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        rows.into_iter().map(decode_account_audit_row).collect()
    }
}

fn decode_authz_row(row: AuthzAuditRow) -> Result<AuthzAuditEvent, IamPgError> {
    let (
        event_id,
        actor_id,
        actor_source,
        target_scope_kind,
        target_scope_id,
        action,
        allowed,
        deny_reason_code,
        delegation_id,
        delegator_id,
        execution_id,
        task_name,
        correlation_id,
        oauth_constrained,
        occurred_at,
    ) = row;
    let outcome = match (allowed, deny_reason_code) {
        (true, None) => AuthzOutcome::Allowed,
        (false, Some(reason_code)) => AuthzOutcome::Denied { reason_code },
        _ => {
            return Err(IamPgError::Corrupt(DataIntegrityError::new(
                IAM_AUTHZ_AUDIT_EVENTS_TABLE,
                "allowed",
                "inconsistent allowed flag and deny_reason_code",
            )));
        }
    };
    let record = AuthzAuditRecord::from_parts(
        actor_id,
        actor_source,
        target_scope_kind,
        target_scope_id,
        action,
        outcome,
        delegation_id,
        delegator_id,
        execution_id,
        task_name,
        correlation_id,
        oauth_constrained,
        occurred_at.as_epoch_ms(),
    );
    Ok(AuthzAuditEvent::new(
        AuthzAuditEventId::from_uuid(event_id),
        record,
    ))
}

fn decode_account_audit_row(row: AccountAuditRow) -> Result<(Uuid, AccountAuditEvent), IamPgError> {
    let (
        event_id,
        principal_raw,
        kind_raw,
        prev_ver_raw,
        new_ver_raw,
        auth_ver_raw,
        status_raw,
        revocation_watermark,
        invalidate_sessions,
        occurred_at,
    ) = row;
    let principal_id = PrincipalId::parse(&principal_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "principal_id",
            "invalid persisted principal_id",
        ))
    })?;
    let kind = AccountAuditKind::parse(&kind_raw).ok_or_else(|| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "event_kind",
            format!("unrecognized account audit kind `{kind_raw}`"),
        ))
    })?;
    let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "status",
            format!("unrecognized account status `{status_raw}`"),
        ))
    })?;
    let previous_version = u64::try_from(prev_ver_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "previous_version",
            "negative previous_version",
        ))
    })?;
    let new_version = u64::try_from(new_ver_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "new_version",
            "negative new_version",
        ))
    })?;
    let auth_version = u64::try_from(auth_ver_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNT_AUDIT_EVENTS_TABLE,
            "auth_version",
            "negative auth_version",
        ))
    })?;
    let event = AccountAuditEvent::from_persisted(
        kind,
        principal_id,
        previous_version,
        new_version,
        auth_version,
        status,
        revocation_watermark.map(PgTimestamptz::as_epoch_ms),
        invalidate_sessions,
        occurred_at.as_epoch_ms(),
    );
    Ok((event_id, event))
}

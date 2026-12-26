//! Append-only authorization audit event persistence and bounded actor listing for PostgreSQL.

use crate::PrincipalSource;
use crate::audit::{AuthzAuditRecord, AuthzOutcome};
use svrkit_core::DataIntegrityError;
use svrkit_postgres::sqlx::PgExecutor;
use uuid::Uuid;

use super::codec::{AuthzAuditDbRow, decode_authz_audit_row};
use super::{
    AUTHZ_AUDIT_TABLE_NAME, PgIamError, PgIamStore, SQLSTATE_UNIQUE_VIOLATION, is_sqlstate,
    is_valid_token, quoted_table,
};

/// Maximum bounded page size permitted by `list_authz_audit_events_for_actor`.
pub const MAX_AUTHZ_AUDIT_LIST_LIMIT: i64 = 1_000;

impl PgIamStore {
    /// Appends a secret-free [`AuthzAuditRecord`] row keyed by `event_id`.
    ///
    /// Maps unique violation (`23505`) to [`PgIamError::AlreadyExists`].
    pub async fn insert_authz_audit_event<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        event_id: Uuid,
        record: &AuthzAuditRecord,
    ) -> Result<(), PgIamError> {
        let (allowed, deny_reason_code) = validate_authz_audit_input(event_id, record)?;
        let audit = quoted_table(&self.authz_audit_table);
        let sql = format!(
            "INSERT INTO {audit} \
             (event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
              allowed, deny_reason_code, delegation_id, delegator_id, execution_id, task_name, \
              correlation_id, oauth_constrained, occurred_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"
        );
        let rows = svrkit_postgres::sqlx::query(&sql)
            .bind(event_id)
            .bind(&record.actor_id)
            .bind(&record.actor_source)
            .bind(&record.target_scope_kind)
            .bind(&record.target_scope_id)
            .bind(&record.action)
            .bind(allowed)
            .bind(deny_reason_code)
            .bind(&record.delegation_id)
            .bind(&record.delegator_id)
            .bind(&record.execution_id)
            .bind(&record.task_name)
            .bind(&record.correlation_id)
            .bind(record.oauth_constrained)
            .bind(record.occurred_at.as_millis())
            .execute(executor)
            .await
            .map_err(|err| {
                if is_sqlstate(&err, SQLSTATE_UNIQUE_VIOLATION) {
                    PgIamError::AlreadyExists {
                        entity: "authz_audit_event",
                    }
                } else {
                    PgIamError::Database(err)
                }
            })?
            .rows_affected();

        if rows != 1 {
            return Err(PgIamError::Corrupt(DataIntegrityError::row_count(
                AUTHZ_AUDIT_TABLE_NAME,
                1,
                rows,
            )));
        }

        Ok(())
    }

    /// Lists authorization audit events for `actor_id` ordered newest-first (`occurred_at_ms DESC`),
    /// enforcing a bounded `limit` in `1..=1000` and failing closed on malformed rows.
    pub async fn list_authz_audit_events_for_actor<'e, E: PgExecutor<'e>>(
        &self,
        executor: E,
        actor_id: &str,
        limit: i64,
    ) -> Result<Vec<(Uuid, AuthzAuditRecord)>, PgIamError> {
        if !is_valid_token(actor_id) {
            return Err(PgIamError::InvalidInput { field: "actor_id" });
        }
        validate_authz_audit_limit(limit)?;

        let audit = quoted_table(&self.authz_audit_table);
        let sql = format!(
            "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
                    allowed, deny_reason_code, delegation_id, delegator_id, execution_id, \
                    task_name, correlation_id, oauth_constrained, occurred_at_ms \
             FROM {audit} \
             WHERE actor_id = $1 \
             ORDER BY occurred_at_ms DESC, event_id DESC \
             LIMIT $2"
        );
        let rows: Vec<AuthzAuditDbRow> = svrkit_postgres::sqlx::query_as(&sql)
            .bind(actor_id)
            .bind(limit)
            .fetch_all(executor)
            .await?;

        rows.into_iter().map(decode_authz_audit_row).collect()
    }
}

pub(super) fn validate_authz_audit_limit(limit: i64) -> Result<(), PgIamError> {
    if (1..=MAX_AUTHZ_AUDIT_LIST_LIMIT).contains(&limit) {
        Ok(())
    } else {
        Err(PgIamError::InvalidInput { field: "limit" })
    }
}

pub(super) fn validate_authz_audit_input(
    event_id: Uuid,
    record: &AuthzAuditRecord,
) -> Result<(bool, Option<&str>), PgIamError> {
    if event_id.is_nil() {
        return Err(PgIamError::InvalidInput { field: "event_id" });
    }
    if !is_valid_token(&record.actor_id) {
        return Err(PgIamError::InvalidInput { field: "actor_id" });
    }
    if PrincipalSource::parse(&record.actor_source).is_none() {
        return Err(PgIamError::InvalidInput {
            field: "actor_source",
        });
    }
    if !is_valid_token(&record.target_scope_kind) {
        return Err(PgIamError::InvalidInput {
            field: "target_scope_kind",
        });
    }
    if record
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(PgIamError::InvalidInput {
            field: "target_scope_id",
        });
    }
    if !is_valid_token(&record.action) {
        return Err(PgIamError::InvalidInput { field: "action" });
    }
    for (field, value) in [
        ("delegation_id", record.delegation_id.as_deref()),
        ("delegator_id", record.delegator_id.as_deref()),
        ("execution_id", record.execution_id.as_deref()),
        ("task_name", record.task_name.as_deref()),
        ("correlation_id", record.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(PgIamError::InvalidInput { field });
        }
    }
    match &record.outcome {
        AuthzOutcome::Allowed => Ok((true, None)),
        AuthzOutcome::Denied { reason_code } => {
            if !is_valid_token(reason_code) {
                return Err(PgIamError::InvalidInput {
                    field: "deny_reason_code",
                });
            }
            Ok((false, Some(reason_code.as_str())))
        }
    }
}

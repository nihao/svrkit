//! Unified SQLite + PostgreSQL append-only authorization audit event persistence.

use svrkit_core::{DataIntegrityError, EpochMs, is_valid_visible_token as is_valid_token};
use svrkit_db::{DbRow, DbTx, query};

use crate::PrincipalSource;
use crate::audit::{AuthzAuditRecord, AuthzOutcome};

use super::store::{SqlIamError, SqlIamStore};

/// Canonical table name storing append-only authorization audit events.
pub const IAM_AUTHZ_AUDIT_TABLE: &str = "iam_authz_audit_events";

/// Maximum bounded page size permitted by [`SqlIamStore::list_authz_audit_events_for_actor`].
pub const MAX_AUTHZ_AUDIT_LIST_LIMIT: i64 = 1_000;

impl SqlIamStore {
    /// Appends a secret-free [`AuthzAuditRecord`] row keyed by `event_id` inside `tx`.
    pub async fn insert_authz_audit_event(
        &self,
        tx: &mut DbTx<'_>,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), SqlIamError> {
        let (allowed, deny_reason_code) = validate_authz_audit_input(event_id, record)?;

        let res = match query(
            "INSERT INTO iam_authz_audit_events \
             (event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
              allowed, deny_reason_code, delegation_id, delegator_id, execution_id, \
              task_name, correlation_id, oauth_constrained, occurred_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(event_id)
        .bind(record.actor_id.as_str())
        .bind(record.actor_source.as_str())
        .bind(record.target_scope_kind.as_str())
        .bind(record.target_scope_id.as_deref())
        .bind(record.action.as_str())
        .bind(allowed)
        .bind(deny_reason_code)
        .bind(record.delegation_id.as_deref())
        .bind(record.delegator_id.as_deref())
        .bind(record.execution_id.as_deref())
        .bind(record.task_name.as_deref())
        .bind(record.correlation_id.as_deref())
        .bind(record.oauth_constrained)
        .bind(record.occurred_at)
        .execute(tx)
        .await
        {
            Ok(res) => res,
            Err(err) if err.is_unique_violation() => {
                return Err(SqlIamError::AlreadyExists {
                    entity: IAM_AUTHZ_AUDIT_TABLE,
                });
            }
            Err(err) => return Err(err.into()),
        };

        if res.rows_affected() != 1 {
            return Err(DataIntegrityError::row_count(
                IAM_AUTHZ_AUDIT_TABLE,
                1,
                res.rows_affected(),
            )
            .into());
        }
        Ok(())
    }

    /// Lists authorization audit events for `actor_id` ordered newest-first
    /// (`occurred_at_ms DESC, event_id DESC`), enforcing a bounded `limit` in `1..=1000`.
    pub async fn list_authz_audit_events_for_actor(
        &self,
        tx: &mut DbTx<'_>,
        actor_id: &str,
        limit: i64,
    ) -> Result<Vec<(String, AuthzAuditRecord)>, SqlIamError> {
        if !is_valid_token(actor_id) {
            return Err(SqlIamError::InvalidInput { field: "actor_id" });
        }
        if !(1..=MAX_AUTHZ_AUDIT_LIST_LIMIT).contains(&limit) {
            return Err(SqlIamError::InvalidInput { field: "limit" });
        }

        let rows = query(
            "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, \
                    action, allowed, deny_reason_code, delegation_id, delegator_id, \
                    execution_id, task_name, correlation_id, oauth_constrained, \
                    occurred_at_ms \
             FROM iam_authz_audit_events \
             WHERE actor_id = $1 \
             ORDER BY occurred_at_ms DESC, event_id DESC \
             LIMIT $2",
        )
        .bind(actor_id)
        .bind(limit)
        .fetch_all(tx)
        .await?;

        rows.iter().map(decode_authz_audit_row).collect()
    }
}

fn validate_authz_audit_input<'a>(
    event_id: &str,
    record: &'a AuthzAuditRecord,
) -> Result<(bool, Option<&'a str>), SqlIamError> {
    if !is_valid_token(event_id) {
        return Err(SqlIamError::InvalidInput { field: "event_id" });
    }
    if !is_valid_token(&record.actor_id) {
        return Err(SqlIamError::InvalidInput { field: "actor_id" });
    }
    if PrincipalSource::parse(&record.actor_source).is_none() {
        return Err(SqlIamError::InvalidInput {
            field: "actor_source",
        });
    }
    if !is_valid_token(&record.target_scope_kind) {
        return Err(SqlIamError::InvalidInput {
            field: "target_scope_kind",
        });
    }
    if record
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(SqlIamError::InvalidInput {
            field: "target_scope_id",
        });
    }
    if !is_valid_token(&record.action) {
        return Err(SqlIamError::InvalidInput { field: "action" });
    }
    for (field, value) in [
        ("delegation_id", record.delegation_id.as_deref()),
        ("delegator_id", record.delegator_id.as_deref()),
        ("execution_id", record.execution_id.as_deref()),
        ("task_name", record.task_name.as_deref()),
        ("correlation_id", record.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(SqlIamError::InvalidInput { field });
        }
    }
    if record.occurred_at.as_millis() < 0 {
        return Err(SqlIamError::InvalidInput {
            field: "occurred_at_ms",
        });
    }
    match &record.outcome {
        AuthzOutcome::Allowed => Ok((true, None)),
        AuthzOutcome::Denied { reason_code } => {
            if !is_valid_token(reason_code) {
                return Err(SqlIamError::InvalidInput {
                    field: "deny_reason_code",
                });
            }
            Ok((false, Some(reason_code.as_str())))
        }
    }
}

fn decode_required_token(row: &DbRow, field: &'static str) -> Result<String, SqlIamError> {
    let raw: String = row.try_get(field)?;
    if !is_valid_token(&raw) {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            field,
            format!("stored {field} is blank or contains disallowed characters"),
        )
        .into());
    }
    Ok(raw)
}

fn decode_optional_token(row: &DbRow, field: &'static str) -> Result<Option<String>, SqlIamError> {
    let raw: Option<String> = row.try_get(field)?;
    if raw.as_deref().is_some_and(|v| !is_valid_token(v)) {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            field,
            format!("stored optional {field} is blank or contains disallowed characters"),
        )
        .into());
    }
    Ok(raw)
}

fn decode_authz_audit_row(row: &DbRow) -> Result<(String, AuthzAuditRecord), SqlIamError> {
    let event_id = decode_required_token(row, "event_id")?;
    let actor_id = decode_required_token(row, "actor_id")?;
    let actor_source: String = row.try_get("actor_source")?;
    if PrincipalSource::parse(&actor_source).is_none() {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            "actor_source",
            format!("unrecognized actor_source `{actor_source}`"),
        )
        .into());
    }
    let target_scope_kind = decode_required_token(row, "target_scope_kind")?;
    let target_scope_id = decode_optional_token(row, "target_scope_id")?;
    let action = decode_required_token(row, "action")?;
    let allowed: bool = row.try_get("allowed")?;
    let deny_reason_code: Option<String> = row.try_get("deny_reason_code")?;
    let delegation_id = decode_optional_token(row, "delegation_id")?;
    let delegator_id = decode_optional_token(row, "delegator_id")?;
    let execution_id = decode_optional_token(row, "execution_id")?;
    let task_name = decode_optional_token(row, "task_name")?;
    let correlation_id = decode_optional_token(row, "correlation_id")?;
    let oauth_constrained: bool = row.try_get("oauth_constrained")?;
    let occurred_at: EpochMs = row.try_get("occurred_at_ms")?;
    if occurred_at.as_millis() < 0 {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            "occurred_at_ms",
            "stored occurred_at_ms must be non-negative",
        )
        .into());
    }

    let outcome = match (allowed, deny_reason_code) {
        (true, None) => AuthzOutcome::Allowed,
        (true, Some(_)) => {
            return Err(DataIntegrityError::new(
                IAM_AUTHZ_AUDIT_TABLE,
                "deny_reason_code",
                "allowed audit event must not carry a deny_reason_code",
            )
            .into());
        }
        (false, Some(code)) if is_valid_token(&code) => AuthzOutcome::Denied { reason_code: code },
        (false, _) => {
            return Err(DataIntegrityError::new(
                IAM_AUTHZ_AUDIT_TABLE,
                "deny_reason_code",
                "denied audit event requires a valid deny_reason_code",
            )
            .into());
        }
    };

    Ok((
        event_id,
        AuthzAuditRecord {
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
            occurred_at,
        },
    ))
}

//! Append-only authorization audit event persistence and bounded actor listing for SQLite.

use crate::PrincipalSource;
use crate::audit::{AuthzAuditRecord, AuthzOutcome};
use svrkit_core::{DataIntegrityError, EpochMs, is_valid_token};
use svrkit_sqlite::rusqlite::{Connection, Row, Transaction, params};

use svrkit_sqlite::Migration;
use svrkit_sqlite::SqliteError;

use super::{
    SqliteIamError, SqliteIamStore, corrupt_column, decode_bool_flag, is_unique_constraint,
};

/// Canonical SQLite table name storing append-only authorization audit events.
pub const IAM_AUTHZ_AUDIT_TABLE: &str = "iam_authz_audit_events";

/// Maximum bounded page size permitted by [`SqliteIamStore::list_authz_audit_events_for_actor`].
pub const MAX_AUTHZ_AUDIT_LIST_LIMIT: i64 = 1_000;

/// Explicit, idempotent DDL creating `iam_authz_audit_events` and its supporting indexes.
pub const IAM_AUTHZ_AUDIT_SCHEMA_DDL: &str = "\
CREATE TABLE IF NOT EXISTS iam_authz_audit_events (
    event_id TEXT PRIMARY KEY,
    actor_id TEXT NOT NULL,
    actor_source TEXT NOT NULL,
    target_scope_kind TEXT NOT NULL,
    target_scope_id TEXT,
    action TEXT NOT NULL,
    allowed INTEGER NOT NULL CHECK (allowed IN (0, 1)),
    deny_reason_code TEXT,
    delegation_id TEXT,
    delegator_id TEXT,
    execution_id TEXT,
    task_name TEXT,
    correlation_id TEXT,
    oauth_constrained INTEGER NOT NULL CHECK (oauth_constrained IN (0, 1)),
    occurred_at_ms INTEGER NOT NULL CHECK (occurred_at_ms >= 0)
);
CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_occurred_at
    ON iam_authz_audit_events (occurred_at_ms);
CREATE INDEX IF NOT EXISTS idx_iam_authz_audit_events_actor_occurred_at
    ON iam_authz_audit_events (actor_id, occurred_at_ms);";

/// Constructs an explicit [`Migration`] creating `iam_authz_audit_events` at the caller-chosen
/// `version`.
#[must_use]
pub const fn authz_audit_schema_migration(version: i64) -> Migration {
    Migration::new(
        version,
        "create_iam_authz_audit_events",
        IAM_AUTHZ_AUDIT_SCHEMA_DDL,
    )
}

/// Explicitly executes [`IAM_AUTHZ_AUDIT_SCHEMA_DDL`] inside `tx`.
pub fn ensure_authz_audit_table(tx: &Transaction<'_>) -> Result<(), SqliteError> {
    tx.execute_batch(IAM_AUTHZ_AUDIT_SCHEMA_DDL)?;
    Ok(())
}

impl SqliteIamStore {
    /// Returns explicit, idempotent SQLite DDL for `iam_authz_audit_events`.
    #[must_use]
    pub const fn authz_audit_schema_ddl(&self) -> &'static str {
        IAM_AUTHZ_AUDIT_SCHEMA_DDL
    }

    /// Appends a secret-free [`AuthzAuditRecord`] row keyed by `event_id` inside `tx`.
    ///
    /// Maps unique constraint violation on `event_id` to [`SqliteIamError::AlreadyExists`].
    pub fn insert_authz_audit_event(
        &self,
        tx: &Transaction<'_>,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), SqliteIamError> {
        let (allowed, deny_reason_code) = validate_authz_audit_input(event_id, record)?;

        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO iam_authz_audit_events \
                 (event_id, actor_id, actor_source, target_scope_kind, target_scope_id, action, \
                  allowed, deny_reason_code, delegation_id, delegator_id, execution_id, \
                  task_name, correlation_id, oauth_constrained, occurred_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )
            .map_err(SqliteError::from)?;

        let rows = match stmt.execute(params![
            event_id,
            &record.actor_id,
            &record.actor_source,
            &record.target_scope_kind,
            &record.target_scope_id,
            &record.action,
            i64::from(allowed),
            deny_reason_code,
            &record.delegation_id,
            &record.delegator_id,
            &record.execution_id,
            &record.task_name,
            &record.correlation_id,
            i64::from(record.oauth_constrained),
            record.occurred_at.as_millis(),
        ]) {
            Ok(n) => n as u64,
            Err(err) if is_unique_constraint(&err) => {
                return Err(SqliteIamError::AlreadyExists {
                    entity: IAM_AUTHZ_AUDIT_TABLE,
                });
            }
            Err(err) => return Err(SqliteError::from(err).into()),
        };

        if rows != 1 {
            return Err(DataIntegrityError::row_count(IAM_AUTHZ_AUDIT_TABLE, 1, rows).into());
        }

        Ok(())
    }

    /// Lists authorization audit events for `actor_id` ordered newest-first
    /// (`occurred_at_ms DESC, event_id DESC`), enforcing a bounded `limit` in `1..=1000` and
    /// failing closed on malformed rows.
    pub fn list_authz_audit_events_for_actor(
        &self,
        conn: &Connection,
        actor_id: &str,
        limit: i64,
    ) -> Result<Vec<(String, AuthzAuditRecord)>, SqliteIamError> {
        if !is_valid_token(actor_id) {
            return Err(SqliteIamError::InvalidInput { field: "actor_id" });
        }
        validate_authz_audit_limit(limit)?;

        let mut stmt = conn
            .prepare_cached(
                "SELECT event_id, actor_id, actor_source, target_scope_kind, target_scope_id, \
                        action, allowed, deny_reason_code, delegation_id, delegator_id, \
                        execution_id, task_name, correlation_id, oauth_constrained, \
                        occurred_at_ms \
                 FROM iam_authz_audit_events \
                 WHERE actor_id = ?1 \
                 ORDER BY occurred_at_ms DESC, event_id DESC \
                 LIMIT ?2",
            )
            .map_err(SqliteError::from)?;

        let mut rows = stmt
            .query(params![actor_id, limit])
            .map_err(SqliteError::from)?;

        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(SqliteError::from)? {
            out.push(decode_authz_audit_row(row)?);
        }

        Ok(out)
    }
}

fn validate_authz_audit_limit(limit: i64) -> Result<(), SqliteIamError> {
    if (1..=MAX_AUTHZ_AUDIT_LIST_LIMIT).contains(&limit) {
        Ok(())
    } else {
        Err(SqliteIamError::InvalidInput { field: "limit" })
    }
}

fn validate_authz_audit_input<'a>(
    event_id: &str,
    record: &'a AuthzAuditRecord,
) -> Result<(bool, Option<&'a str>), SqliteIamError> {
    if !is_valid_token(event_id) {
        return Err(SqliteIamError::InvalidInput { field: "event_id" });
    }
    if !is_valid_token(&record.actor_id) {
        return Err(SqliteIamError::InvalidInput { field: "actor_id" });
    }
    if PrincipalSource::parse(&record.actor_source).is_none() {
        return Err(SqliteIamError::InvalidInput {
            field: "actor_source",
        });
    }
    if !is_valid_token(&record.target_scope_kind) {
        return Err(SqliteIamError::InvalidInput {
            field: "target_scope_kind",
        });
    }
    if record
        .target_scope_id
        .as_deref()
        .is_some_and(|id| !is_valid_token(id))
    {
        return Err(SqliteIamError::InvalidInput {
            field: "target_scope_id",
        });
    }
    if !is_valid_token(&record.action) {
        return Err(SqliteIamError::InvalidInput { field: "action" });
    }
    for (field, value) in [
        ("delegation_id", record.delegation_id.as_deref()),
        ("delegator_id", record.delegator_id.as_deref()),
        ("execution_id", record.execution_id.as_deref()),
        ("task_name", record.task_name.as_deref()),
        ("correlation_id", record.correlation_id.as_deref()),
    ] {
        if value.is_some_and(|v| !is_valid_token(v)) {
            return Err(SqliteIamError::InvalidInput { field });
        }
    }
    if record.occurred_at.as_millis() < 0 {
        return Err(SqliteIamError::InvalidInput {
            field: "occurred_at_ms",
        });
    }
    match &record.outcome {
        AuthzOutcome::Allowed => Ok((true, None)),
        AuthzOutcome::Denied { reason_code } => {
            if !is_valid_token(reason_code) {
                return Err(SqliteIamError::InvalidInput {
                    field: "deny_reason_code",
                });
            }
            Ok((false, Some(reason_code.as_str())))
        }
    }
}

fn decode_required_token(
    row: &Row<'_>,
    idx: usize,
    field: &'static str,
) -> Result<String, SqliteIamError> {
    let raw: String = row
        .get(idx)
        .map_err(|err| corrupt_column(IAM_AUTHZ_AUDIT_TABLE, field, err))?;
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

fn decode_optional_token(
    row: &Row<'_>,
    idx: usize,
    field: &'static str,
) -> Result<Option<String>, SqliteIamError> {
    let raw: Option<String> = row
        .get(idx)
        .map_err(|err| corrupt_column(IAM_AUTHZ_AUDIT_TABLE, field, err))?;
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

fn decode_authz_audit_row(row: &Row<'_>) -> Result<(String, AuthzAuditRecord), SqliteIamError> {
    let event_id = decode_required_token(row, 0, "event_id")?;
    let actor_id = decode_required_token(row, 1, "actor_id")?;
    let actor_source: String = row
        .get(2)
        .map_err(|err| corrupt_column(IAM_AUTHZ_AUDIT_TABLE, "actor_source", err))?;
    if PrincipalSource::parse(&actor_source).is_none() {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            "actor_source",
            format!("unrecognized actor_source `{actor_source}`"),
        )
        .into());
    }
    let target_scope_kind = decode_required_token(row, 3, "target_scope_kind")?;
    let target_scope_id = decode_optional_token(row, 4, "target_scope_id")?;
    let action = decode_required_token(row, 5, "action")?;
    let allowed = decode_bool_flag(row, 6, IAM_AUTHZ_AUDIT_TABLE, "allowed")?;
    let deny_reason_code: Option<String> = row
        .get(7)
        .map_err(|err| corrupt_column(IAM_AUTHZ_AUDIT_TABLE, "deny_reason_code", err))?;
    let delegation_id = decode_optional_token(row, 8, "delegation_id")?;
    let delegator_id = decode_optional_token(row, 9, "delegator_id")?;
    let execution_id = decode_optional_token(row, 10, "execution_id")?;
    let task_name = decode_optional_token(row, 11, "task_name")?;
    let correlation_id = decode_optional_token(row, 12, "correlation_id")?;
    let oauth_constrained = decode_bool_flag(row, 13, IAM_AUTHZ_AUDIT_TABLE, "oauth_constrained")?;
    let occurred_at_ms: i64 = row
        .get(14)
        .map_err(|err| corrupt_column(IAM_AUTHZ_AUDIT_TABLE, "occurred_at_ms", err))?;
    if occurred_at_ms < 0 {
        return Err(DataIntegrityError::new(
            IAM_AUTHZ_AUDIT_TABLE,
            "occurred_at_ms",
            format!("stored occurred_at_ms {occurred_at_ms} must be non-negative"),
        )
        .into());
    }

    let outcome = match (allowed, deny_reason_code) {
        (true, None) => AuthzOutcome::Allowed,
        (true, Some(_)) => {
            return Err(DataIntegrityError::new(
                IAM_AUTHZ_AUDIT_TABLE,
                "deny_reason_code",
                "allowed audit event must not store deny_reason_code",
            )
            .into());
        }
        (false, Some(reason_code)) if is_valid_token(&reason_code) => {
            AuthzOutcome::Denied { reason_code }
        }
        (false, _) => {
            return Err(DataIntegrityError::new(
                IAM_AUTHZ_AUDIT_TABLE,
                "deny_reason_code",
                "denied audit event must store a valid deny_reason_code",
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
            occurred_at: EpochMs::from_millis(occurred_at_ms),
        },
    ))
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "unit test assertions")]
mod tests {
    use svrkit_core::{ClassifyRetry as _, RetryClass};

    use svrkit_sqlite::SqlitePool;

    use super::*;

    fn sample_allow_record(occurred_at_ms: i64) -> AuthzAuditRecord {
        AuthzAuditRecord {
            actor_id: "u-audit-1".to_owned(),
            actor_source: "opaque_session".to_owned(),
            target_scope_kind: "global".to_owned(),
            target_scope_id: None,
            action: "tenant.read".to_owned(),
            outcome: AuthzOutcome::Allowed,
            delegation_id: None,
            delegator_id: None,
            execution_id: None,
            task_name: None,
            correlation_id: Some("corr-1".to_owned()),
            oauth_constrained: false,
            occurred_at: EpochMs::from_millis(occurred_at_ms),
        }
    }

    #[test]
    fn sqlite_authz_audit_insert_list_validation_and_corrupt_row_fail_closed() {
        let store = SqliteIamStore::new();
        assert!(
            store
                .authz_audit_schema_ddl()
                .contains("CREATE TABLE IF NOT EXISTS iam_authz_audit_events")
        );

        let pool = SqlitePool::open_in_memory().expect("in-memory pool");
        pool.migrate(&[authz_audit_schema_migration(1)])
            .expect("migrate authz audit");

        let allow = sample_allow_record(1_000);
        let deny = AuthzAuditRecord {
            outcome: AuthzOutcome::Denied {
                reason_code: "NO_MATCHING_GRANT".to_owned(),
            },
            occurred_at: EpochMs::from_millis(2_000),
            ..sample_allow_record(2_000)
        };

        pool.write_tx::<_, SqliteIamError, _>(|tx| {
            store.insert_authz_audit_event(tx, "evt-1", &allow)?;
            store.insert_authz_audit_event(tx, "evt-2", &deny)?;
            Ok(())
        })
        .expect("insert audit events");

        // Duplicate event_id -> AlreadyExists.
        let dup = pool
            .write_tx::<_, SqliteIamError, _>(|tx| {
                store.insert_authz_audit_event(tx, "evt-1", &allow)
            })
            .expect_err("duplicate event_id must fail");
        assert!(matches!(
            dup,
            SqliteIamError::AlreadyExists {
                entity: IAM_AUTHZ_AUDIT_TABLE
            }
        ));
        assert_eq!(dup.retry_class(), RetryClass::Permanent);

        // Input validation rejects invalid event_id, actor_source, negative occurred_at, limit bounds.
        for bad_limit in [i64::MIN, -1, 0, MAX_AUTHZ_AUDIT_LIST_LIMIT + 1, i64::MAX] {
            let err = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    store.list_authz_audit_events_for_actor(conn, "u-audit-1", bad_limit)
                })
                .expect_err("invalid limit must fail");
            assert!(matches!(
                err,
                SqliteIamError::InvalidInput { field: "limit" }
            ));
        }

        for bad_actor in ["", "  ", " leading", "trailing ", "bad\nid"] {
            let err = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    store.list_authz_audit_events_for_actor(conn, bad_actor, 10)
                })
                .expect_err("invalid actor_id must fail");
            assert!(matches!(
                err,
                SqliteIamError::InvalidInput { field: "actor_id" }
            ));
        }

        let listed = pool
            .read::<_, SqliteIamError, _>(|conn| {
                store.list_authz_audit_events_for_actor(conn, "u-audit-1", 10)
            })
            .expect("list audit events");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0], ("evt-2".to_owned(), deny));
        assert_eq!(listed[1], ("evt-1".to_owned(), allow));

        // Corrupt rows fail closed with DataIntegrityError.
        for (label, sql) in [
            (
                "corrupt actor_source",
                "UPDATE iam_authz_audit_events SET actor_source = 'magic_header' WHERE event_id = 'evt-1'",
            ),
            (
                "allowed with deny_reason_code",
                "UPDATE iam_authz_audit_events SET actor_source = 'opaque_session', deny_reason_code = 'BOGUS' WHERE event_id = 'evt-1'",
            ),
            (
                "denied without deny_reason_code",
                "UPDATE iam_authz_audit_events SET deny_reason_code = NULL WHERE event_id = 'evt-2'",
            ),
            (
                "negative occurred_at_ms",
                "PRAGMA ignore_check_constraints = ON; \
                 UPDATE iam_authz_audit_events SET deny_reason_code = 'NO_MATCHING_GRANT', occurred_at_ms = -5 WHERE event_id = 'evt-2'; \
                 PRAGMA ignore_check_constraints = OFF;",
            ),
        ] {
            pool.write_tx::<_, SqliteError, _>(|tx| {
                tx.execute_batch(sql)?;
                Ok(())
            })
            .expect(label);
            let err = pool
                .read::<_, SqliteIamError, _>(|conn| {
                    store.list_authz_audit_events_for_actor(conn, "u-audit-1", 10)
                })
                .expect_err(label);
            assert!(
                matches!(err, SqliteIamError::Corrupt(_)),
                "expected Corrupt for {label}, got {err:?}"
            );
            assert_eq!(err.retry_class(), RetryClass::Permanent);
            // Reset evt-1 before testing evt-2 mutations.
            if label == "allowed with deny_reason_code" {
                pool.write_tx::<_, SqliteError, _>(|tx| {
                    tx.execute(
                        "UPDATE iam_authz_audit_events SET deny_reason_code = NULL WHERE event_id = 'evt-1'",
                        [],
                    )?;
                    Ok(())
                })
                .expect("reset evt-1");
            }
        }
    }
}

//! Unified SQLite + PostgreSQL persistence for principal authorization snapshots and grants.

use svrkit_core::{DataIntegrityError, EpochMs, is_valid_token};
use svrkit_db::{DbRow, DbTx, query};

use crate::access::ValidityWindow;
use crate::port::{OwnedGrant, OwnedGrantSource, OwnedPrincipalSnapshot, OwnedScope};
use crate::principal::PrincipalId;

use super::store::{SqlIamError, SqlIamStore};

/// Canonical table storing principal authorization snapshot status (`active` / `revoked`).
pub const IAM_PRINCIPAL_SNAPSHOTS_TABLE: &str = "iam_principal_snapshots";

/// Canonical table storing normalized authorization grants owned by a principal.
pub const IAM_GRANTS_TABLE: &str = "iam_grants";

impl SqlIamStore {
    /// Loads the authoritative [`OwnedPrincipalSnapshot`] for `principal_id` inside `tx`.
    pub async fn load_principal_snapshot(
        &self,
        tx: &mut DbTx<'_>,
        principal_id: &PrincipalId,
    ) -> Result<Option<OwnedPrincipalSnapshot>, SqlIamError> {
        let Some(head) =
            query("SELECT active, revoked FROM iam_principal_snapshots WHERE principal_id = $1")
                .bind(principal_id.as_str())
                .fetch_optional(tx)
                .await?
        else {
            return Ok(None);
        };

        let active: bool = head.try_get("active")?;
        let revoked: bool = head.try_get("revoked")?;

        let rows = query(
            "SELECT source_kind, source_name, scope_kind, scope_id, actions_json, \
                    revoked, not_before_ms, expires_at_ms \
             FROM iam_grants \
             WHERE principal_id = $1 \
             ORDER BY grant_idx ASC",
        )
        .bind(principal_id.as_str())
        .fetch_all(tx)
        .await?;

        let grants = rows
            .iter()
            .map(decode_grant_row)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Some(OwnedPrincipalSnapshot {
            principal: principal_id.clone(),
            active,
            revoked,
            grants,
        }))
    }

    /// Atomically replaces the stored authorization snapshot and grants for `snapshot.principal`
    /// inside `tx`.
    pub async fn replace_principal_grants(
        &self,
        tx: &mut DbTx<'_>,
        snapshot: &OwnedPrincipalSnapshot,
    ) -> Result<(), SqlIamError> {
        validate_snapshot(snapshot)?;

        query(
            "INSERT INTO iam_principal_snapshots (principal_id, active, revoked) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (principal_id) DO UPDATE \
             SET active = excluded.active, revoked = excluded.revoked",
        )
        .bind(snapshot.principal.as_str())
        .bind(snapshot.active)
        .bind(snapshot.revoked)
        .execute(tx)
        .await?;

        query("DELETE FROM iam_grants WHERE principal_id = $1")
            .bind(snapshot.principal.as_str())
            .execute(tx)
            .await?;

        for (idx, grant) in snapshot.grants.iter().enumerate() {
            let grant_idx =
                i64::try_from(idx).map_err(|_| SqlIamError::InvalidInput { field: "grants" })?;
            let (source_kind, source_name) = match &grant.source {
                OwnedGrantSource::Role(name) => ("role", name.as_str()),
                OwnedGrantSource::Relation(name) => ("relation", name.as_str()),
            };
            let (scope_kind, scope_id) = match &grant.scope {
                OwnedScope::Global => ("global", None),
                OwnedScope::Resource { kind, id } => (kind.as_str(), Some(id.as_str())),
            };
            let actions_json = serde_json::to_string(&grant.actions)
                .map_err(|_| SqlIamError::InvalidInput { field: "actions" })?;

            query(
                "INSERT INTO iam_grants \
                 (principal_id, grant_idx, source_kind, source_name, scope_kind, scope_id, \
                  actions_json, revoked, not_before_ms, expires_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            )
            .bind(snapshot.principal.as_str())
            .bind(grant_idx)
            .bind(source_kind)
            .bind(source_name)
            .bind(scope_kind)
            .bind(scope_id)
            .bind(actions_json)
            .bind(grant.revoked)
            .bind(grant.validity.not_before)
            .bind(grant.validity.expires_at)
            .execute(tx)
            .await?;
        }

        Ok(())
    }
}

fn validate_snapshot(snapshot: &OwnedPrincipalSnapshot) -> Result<(), SqlIamError> {
    for grant in &snapshot.grants {
        match &grant.source {
            OwnedGrantSource::Role(name) | OwnedGrantSource::Relation(name) => {
                if !is_valid_token(name) {
                    return Err(SqlIamError::InvalidInput {
                        field: "source_name",
                    });
                }
            }
        }
        match &grant.scope {
            OwnedScope::Global => {}
            OwnedScope::Resource { kind, id } => {
                if !is_valid_token(kind) || kind == "global" {
                    return Err(SqlIamError::InvalidInput {
                        field: "scope_kind",
                    });
                }
                if !is_valid_token(id) {
                    return Err(SqlIamError::InvalidInput { field: "scope_id" });
                }
            }
        }
        for action in &grant.actions {
            if !is_valid_token(action) {
                return Err(SqlIamError::InvalidInput { field: "actions" });
            }
        }
    }
    Ok(())
}

fn decode_grant_row(row: &DbRow) -> Result<OwnedGrant, SqlIamError> {
    let source_kind: String = row.try_get("source_kind")?;
    let source_name: String = row.try_get("source_name")?;
    if !is_valid_token(&source_name) {
        return Err(DataIntegrityError::new(
            IAM_GRANTS_TABLE,
            "source_name",
            "stored grant source_name is blank or contains disallowed characters",
        )
        .into());
    }
    let source = match source_kind.as_str() {
        "role" => OwnedGrantSource::Role(source_name),
        "relation" => OwnedGrantSource::Relation(source_name),
        other => {
            return Err(DataIntegrityError::new(
                IAM_GRANTS_TABLE,
                "source_kind",
                format!("unrecognized grant source_kind `{other}`"),
            )
            .into());
        }
    };

    let scope_kind: String = row.try_get("scope_kind")?;
    let scope_id: Option<String> = row.try_get("scope_id")?;
    let scope = match (scope_kind.as_str(), scope_id) {
        ("global", None) => OwnedScope::Global,
        ("global", Some(_)) => {
            return Err(DataIntegrityError::new(
                IAM_GRANTS_TABLE,
                "scope_id",
                "global scope grant must not carry scope_id",
            )
            .into());
        }
        (_, Some(id)) if is_valid_token(&scope_kind) && is_valid_token(&id) => {
            OwnedScope::Resource {
                kind: scope_kind,
                id,
            }
        }
        _ => {
            return Err(DataIntegrityError::new(
                IAM_GRANTS_TABLE,
                "scope_kind",
                "stored resource grant has invalid scope_kind or missing scope_id",
            )
            .into());
        }
    };

    let actions_json: String = row.try_get("actions_json")?;
    let actions: Vec<String> = serde_json::from_str(&actions_json)
        .map_err(|err| DataIntegrityError::decode(IAM_GRANTS_TABLE, "actions_json", err))?;
    if actions.iter().any(|a| !is_valid_token(a)) {
        return Err(DataIntegrityError::new(
            IAM_GRANTS_TABLE,
            "actions_json",
            "stored grant action is blank or contains disallowed characters",
        )
        .into());
    }

    let revoked: bool = row.try_get("revoked")?;
    let not_before: Option<EpochMs> = row.try_get("not_before_ms")?;
    let expires_at: Option<EpochMs> = row.try_get("expires_at_ms")?;

    Ok(OwnedGrant {
        source,
        scope,
        actions,
        revoked,
        validity: ValidityWindow {
            not_before,
            expires_at,
        },
    })
}

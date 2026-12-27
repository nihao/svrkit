//! Native PostgreSQL principal grant snapshot persistence using a single `UNNEST` batch `INSERT`
//! (zero N+1 insert loops) and optional grant-time [`SodConflictMatrix`] enforcement.

use serde_json::Value as JsonValue;
use sqlx::types::Json as SqlxJson;
use svrkit_core::DataIntegrityError;
use svrkit_pg::{PgError, PgSqlState, PgTimestamptz, PgTxEnv, extract_sqlstate};

use crate::access::{
    OwnedGrant, OwnedGrantSource, OwnedPrincipalSnapshot, OwnedScope, PermissionLattice,
    SodConflictMatrix, ValidityWindow,
};
use crate::pg::ddl::{IAM_GRANTS_TABLE, IAM_PRINCIPAL_SNAPSHOTS_TABLE};
use crate::pg::{IamPgError, PgIamRepo};
use crate::principal::PrincipalId;

type GrantRow = (
    String,
    String,
    String,
    Option<String>,
    SqlxJson<Vec<String>>,
    bool,
    Option<PgTimestamptz>,
    Option<PgTimestamptz>,
);

impl<E: PgTxEnv + ?Sized> PgIamRepo<'_, E> {
    /// Atomically replaces a principal's snapshot header and grants using a **single**
    /// `INSERT INTO "{schema}".iam_grants ... SELECT * FROM UNNEST(...)` batch statement.
    pub async fn replace_principal_grants(
        &mut self,
        snapshot: &OwnedPrincipalSnapshot,
    ) -> Result<(), IamPgError> {
        let now = self.env.clock().now_ms();
        let schema = self.env.default_schema().clone();
        let snapshots_tbl = schema.qualify_table(IAM_PRINCIPAL_SNAPSHOTS_TABLE)?;
        let grants_tbl = schema.qualify_table(IAM_GRANTS_TABLE)?;

        let upsert_snap = format!(
            "INSERT INTO {snapshots_tbl} (principal_id, active, revoked, updated_at) \
             VALUES ($1, $2, $3, $4) \
             ON CONFLICT (principal_id) DO UPDATE \
             SET active = EXCLUDED.active, \
                 revoked = EXCLUDED.revoked, \
                 updated_at = EXCLUDED.updated_at"
        );
        let snap_res = sqlx::query(&upsert_snap)
            .bind(snapshot.principal().as_str())
            .bind(snapshot.is_active())
            .bind(snapshot.is_revoked())
            .bind(PgTimestamptz::from_epoch_ms(now))
            .execute(self.env.conn())
            .await;

        if let Err(err) = snap_res {
            if extract_sqlstate(&err) == Some(PgSqlState::ForeignKeyViolation) {
                return Err(IamPgError::NotFound { entity: "account" });
            }
            return Err(IamPgError::Pg(PgError::Database(err)));
        }

        let delete_grants = format!("DELETE FROM {grants_tbl} WHERE principal_id = $1");
        sqlx::query(&delete_grants)
            .bind(snapshot.principal().as_str())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let grants = snapshot.grants();
        if grants.is_empty() {
            return Ok(());
        }

        let n = grants.len();
        let mut grant_indices: Vec<i32> = Vec::with_capacity(n);
        let mut source_kinds: Vec<String> = Vec::with_capacity(n);
        let mut source_names: Vec<String> = Vec::with_capacity(n);
        let mut scope_kinds: Vec<String> = Vec::with_capacity(n);
        let mut scope_ids: Vec<Option<String>> = Vec::with_capacity(n);
        let mut actions_json: Vec<JsonValue> = Vec::with_capacity(n);
        let mut revoked_flags: Vec<bool> = Vec::with_capacity(n);
        let mut not_befores: Vec<Option<PgTimestamptz>> = Vec::with_capacity(n);
        let mut expires_ats: Vec<Option<PgTimestamptz>> = Vec::with_capacity(n);

        for (idx, grant) in grants.iter().enumerate() {
            let idx_i32 = i32::try_from(idx).map_err(|_| IamPgError::InvalidInput {
                field: "grants",
                reason: "grant count exceeds PostgreSQL INTEGER range".to_owned(),
            })?;
            grant_indices.push(idx_i32);

            let (sk, sn) = match grant.source() {
                OwnedGrantSource::Role(name) => ("role", name.as_str()),
                OwnedGrantSource::Relation(name) => ("relation", name.as_str()),
            };
            source_kinds.push(sk.to_owned());
            source_names.push(sn.to_owned());

            let (scope_k, scope_id) = match grant.scope() {
                OwnedScope::Global => ("global", None),
                OwnedScope::Resource { kind, id } => (kind.as_str(), Some(id.clone())),
            };
            scope_kinds.push(scope_k.to_owned());
            scope_ids.push(scope_id);

            let actions_val =
                serde_json::to_value(grant.actions()).map_err(|_| IamPgError::InvalidInput {
                    field: "actions",
                    reason: "failed to encode grant actions as JSONB".to_owned(),
                })?;
            actions_json.push(actions_val);

            revoked_flags.push(grant.is_revoked());
            not_befores.push(
                grant
                    .validity()
                    .not_before()
                    .map(PgTimestamptz::from_epoch_ms),
            );
            expires_ats.push(
                grant
                    .validity()
                    .expires_at()
                    .map(PgTimestamptz::from_epoch_ms),
            );
        }

        let batch_insert = format!(
            "INSERT INTO {grants_tbl} (\
                principal_id, grant_idx, source_kind, source_name, scope_kind, scope_id, \
                actions, revoked, not_before, expires_at\
            ) \
            SELECT $1, u.grant_idx, u.source_kind, u.source_name, u.scope_kind, u.scope_id, \
                   u.actions, u.revoked, u.not_before, u.expires_at \
            FROM UNNEST(\
                $2::INTEGER[], $3::TEXT[], $4::TEXT[], $5::TEXT[], $6::TEXT[], \
                $7::JSONB[], $8::BOOLEAN[], $9::TIMESTAMPTZ[], $10::TIMESTAMPTZ[]\
            ) AS u(\
                grant_idx, source_kind, source_name, scope_kind, scope_id, \
                actions, revoked, not_before, expires_at\
            )"
        );
        sqlx::query(&batch_insert)
            .bind(snapshot.principal().as_str())
            .bind(&grant_indices)
            .bind(&source_kinds)
            .bind(&source_names)
            .bind(&scope_kinds)
            .bind(&scope_ids)
            .bind(&actions_json)
            .bind(&revoked_flags)
            .bind(&not_befores)
            .bind(&expires_ats)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(())
    }

    /// Validates `snapshot`'s active grants against `sod` (expanding implied roles/actions through
    /// `lattice` when supplied) at the transaction clock timestamp BEFORE persisting them via
    /// [`Self::replace_principal_grants`].
    pub async fn replace_principal_grants_checked(
        &mut self,
        snapshot: &OwnedPrincipalSnapshot,
        lattice: Option<&PermissionLattice>,
        sod: &SodConflictMatrix,
    ) -> Result<(), IamPgError> {
        let now = self.env.clock().now_ms();
        let sod_check =
            snapshot.with_borrowed(|borrowed| sod.check_grants(borrowed.grants(), lattice, now));
        sod_check?;
        self.replace_principal_grants(snapshot).await
    }

    /// Loads a principal's [`OwnedPrincipalSnapshot`] (header + ordered grants).
    pub async fn load_principal_snapshot(
        &mut self,
        principal_id: &PrincipalId,
    ) -> Result<Option<OwnedPrincipalSnapshot>, IamPgError> {
        let schema = self.env.default_schema().clone();
        let snapshots_tbl = schema.qualify_table(IAM_PRINCIPAL_SNAPSHOTS_TABLE)?;
        let grants_tbl = schema.qualify_table(IAM_GRANTS_TABLE)?;

        let snap_sql =
            format!("SELECT active, revoked FROM {snapshots_tbl} WHERE principal_id = $1");
        let header: Option<(bool, bool)> = sqlx::query_as(&snap_sql)
            .bind(principal_id.as_str())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let Some((active, revoked)) = header else {
            return Ok(None);
        };

        let grants_sql = format!(
            "SELECT source_kind, source_name, scope_kind, scope_id, actions, \
                    revoked, not_before, expires_at \
             FROM {grants_tbl} \
             WHERE principal_id = $1 \
             ORDER BY grant_idx ASC"
        );
        let rows: Vec<GrantRow> = sqlx::query_as(&grants_sql)
            .bind(principal_id.as_str())
            .fetch_all(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        let mut grants = Vec::with_capacity(rows.len());
        for (
            source_kind,
            source_name,
            scope_kind,
            scope_id,
            SqlxJson(actions),
            grant_revoked,
            not_before,
            expires_at,
        ) in rows
        {
            let source = match source_kind.as_str() {
                "role" => OwnedGrantSource::Role(source_name),
                "relation" => OwnedGrantSource::Relation(source_name),
                other => {
                    return Err(IamPgError::Corrupt(DataIntegrityError::new(
                        IAM_GRANTS_TABLE,
                        "source_kind",
                        format!("unrecognized grant source_kind `{other}`"),
                    )));
                }
            };
            let scope = match (scope_kind.as_str(), scope_id) {
                ("global", None) => OwnedScope::Global,
                (kind, Some(id)) => OwnedScope::resource(kind, id),
                _ => {
                    return Err(IamPgError::Corrupt(DataIntegrityError::new(
                        IAM_GRANTS_TABLE,
                        "scope_kind",
                        "inconsistent persisted scope_kind and scope_id",
                    )));
                }
            };
            let grant = OwnedGrant::try_new(source, scope, actions)?
                .with_revoked(grant_revoked)
                .with_validity(ValidityWindow::from_bounds(
                    not_before.map(PgTimestamptz::as_epoch_ms),
                    expires_at.map(PgTimestamptz::as_epoch_ms),
                ));
            grants.push(grant);
        }

        Ok(Some(
            OwnedPrincipalSnapshot::new(principal_id.clone(), grants)
                .with_active(active)
                .with_revoked(revoked),
        ))
    }
}

//! Atomic PostgreSQL account lifecycle, external identity linking, session revocation,
//! grant snapshot syncing, and account audit event persistence.

use svrkit_core::{DataIntegrityError, EpochMs};
use svrkit_pg::{PgError, PgSqlState, PgTimestamptz, PgTxEnv, extract_sqlstate};

use crate::identity::account::{
    AccountAuditEvent, AccountError, AccountRecord, AccountStatus, AccountTransition,
    ExternalIdentityLink,
};
use crate::pg::ddl::{
    IAM_ACCOUNT_AUDIT_EVENTS_TABLE, IAM_ACCOUNTS_TABLE, IAM_EXTERNAL_IDENTITIES_TABLE,
    IAM_GRANTS_TABLE, IAM_PRINCIPAL_SNAPSHOTS_TABLE, IAM_SESSIONS_TABLE,
};
use crate::pg::{IamPgError, PgIamRepo};
use crate::principal::{PrincipalId, PrincipalKind};

type AccountRow = (
    String,
    String,
    String,
    i64,
    i64,
    Option<PgTimestamptz>,
    PgTimestamptz,
    PgTimestamptz,
);

impl<E: PgTxEnv + ?Sized> PgIamRepo<'_, E> {
    /// Atomically creates a new active account, initializes its active grant snapshot header, and
    /// appends a `created` [`AccountAuditEvent`] in the active transaction.
    pub async fn create_account(
        &mut self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
    ) -> Result<AccountTransition, IamPgError> {
        let now = self.env.clock().now_ms();
        let transition = AccountRecord::create(principal_id, kind, now);
        let acct = transition.account();
        let schema = self.env.default_schema().clone();
        let accounts_tbl = schema.qualify_table(IAM_ACCOUNTS_TABLE)?;
        let snapshots_tbl = schema.qualify_table(IAM_PRINCIPAL_SNAPSHOTS_TABLE)?;

        let insert_sql = format!(
            "INSERT INTO {accounts_tbl} (\
                principal_id, principal_kind, status, version, auth_version, \
                revocation_watermark, created_at, updated_at\
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        );
        let res = sqlx::query(&insert_sql)
            .bind(acct.principal_id().as_str())
            .bind(acct.kind().as_str())
            .bind(acct.status().as_str())
            .bind(to_pg_i64(acct.version(), "version")?)
            .bind(to_pg_i64(acct.auth_version(), "auth_version")?)
            .bind(
                acct.revocation_watermark()
                    .map(PgTimestamptz::from_epoch_ms),
            )
            .bind(PgTimestamptz::from_epoch_ms(acct.created_at()))
            .bind(PgTimestamptz::from_epoch_ms(acct.updated_at()))
            .execute(self.env.conn())
            .await;

        if let Err(err) = res {
            if extract_sqlstate(&err) == Some(PgSqlState::UniqueViolation) {
                return Err(IamPgError::AlreadyExists { entity: "account" });
            }
            return Err(IamPgError::Pg(PgError::Database(err)));
        }

        let snap_sql = format!(
            "INSERT INTO {snapshots_tbl} (principal_id, active, revoked, updated_at) \
             VALUES ($1, TRUE, FALSE, $2) \
             ON CONFLICT (principal_id) DO UPDATE \
             SET active = TRUE, revoked = FALSE, updated_at = EXCLUDED.updated_at"
        );
        sqlx::query(&snap_sql)
            .bind(acct.principal_id().as_str())
            .bind(PgTimestamptz::from_epoch_ms(now))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        self.insert_account_audit_event(transition.audit_event())
            .await?;
        Ok(transition)
    }

    /// Loads an [`AccountRecord`] by [`PrincipalId`].
    pub async fn load_account(
        &mut self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamPgError> {
        let accounts_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_ACCOUNTS_TABLE)?;
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark, created_at, updated_at \
             FROM {accounts_tbl} WHERE principal_id = $1"
        );
        let row: Option<AccountRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        row.map(decode_account_row).transpose()
    }

    /// Atomically updates account status with optimistic concurrency (`expected_version`) inside
    /// the active transaction:
    /// 1. Updates `"{schema}".iam_accounts` (advancing `auth_version` and `revocation_watermark`
    ///    when disabling/suspending).
    /// 2. When transitioning to `Disabled` or `Suspended`, revokes all active sessions in
    ///    `"{schema}".iam_sessions`, marks `"{schema}".iam_principal_snapshots` inactive/revoked,
    ///    and clears active grants in `"{schema}".iam_grants`.
    /// 3. When transitioning back to `Active`, syncs `"{schema}".iam_principal_snapshots` active
    ///    (preserving `auth_version` and `revocation_watermark` monotonically).
    /// 4. Appends an [`AccountAuditEvent`] to `"{schema}".iam_account_audit_events`.
    pub async fn update_account_status(
        &mut self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
    ) -> Result<AccountTransition, IamPgError> {
        let now = self.env.clock().now_ms();
        let current = self.load_account_for_update(principal_id).await?;
        let transition = current.set_status(expected_version, next, now)?;
        self.apply_account_update(&transition, expected_version)
            .await?;

        let schema = self.env.default_schema().clone();
        let snapshots_tbl = schema.qualify_table(IAM_PRINCIPAL_SNAPSHOTS_TABLE)?;
        let grants_tbl = schema.qualify_table(IAM_GRANTS_TABLE)?;

        if !next.is_active() {
            let _ = self.revoke_principal_sessions(principal_id).await?;

            let upsert_snap = format!(
                "INSERT INTO {snapshots_tbl} (principal_id, active, revoked, updated_at) \
                 VALUES ($1, FALSE, TRUE, $2) \
                 ON CONFLICT (principal_id) DO UPDATE \
                 SET active = FALSE, revoked = TRUE, updated_at = EXCLUDED.updated_at"
            );
            sqlx::query(&upsert_snap)
                .bind(principal_id.as_str())
                .bind(PgTimestamptz::from_epoch_ms(now))
                .execute(self.env.conn())
                .await
                .map_err(PgError::Database)?;

            let clear_grants = format!("DELETE FROM {grants_tbl} WHERE principal_id = $1");
            sqlx::query(&clear_grants)
                .bind(principal_id.as_str())
                .execute(self.env.conn())
                .await
                .map_err(PgError::Database)?;
        } else {
            let sync_snap = format!(
                "UPDATE {snapshots_tbl} \
                 SET active = TRUE, revoked = FALSE, updated_at = $1 \
                 WHERE principal_id = $2"
            );
            sqlx::query(&sync_snap)
                .bind(PgTimestamptz::from_epoch_ms(now))
                .bind(principal_id.as_str())
                .execute(self.env.conn())
                .await
                .map_err(PgError::Database)?;
        }

        self.insert_account_audit_event(transition.audit_event())
            .await?;
        Ok(transition)
    }

    /// Atomically invalidates all credentials and active sessions for `principal_id` (bumping
    /// `auth_version` and `revocation_watermark`), revoking sessions and recording an
    /// [`AccountAuditEvent`] in the same transaction.
    pub async fn invalidate_account_credentials(
        &mut self,
        principal_id: &PrincipalId,
        expected_version: u64,
    ) -> Result<AccountTransition, IamPgError> {
        let now = self.env.clock().now_ms();
        let current = self.load_account_for_update(principal_id).await?;
        let transition = current.invalidate_credentials(expected_version, now)?;
        self.apply_account_update(&transition, expected_version)
            .await?;
        let _ = self.revoke_principal_sessions(principal_id).await?;
        self.insert_account_audit_event(transition.audit_event())
            .await?;
        Ok(transition)
    }

    /// Atomically advances the account revocation watermark monotonically, revoking sessions
    /// issued strictly before `watermark` and recording an [`AccountAuditEvent`].
    pub async fn advance_revocation_watermark(
        &mut self,
        principal_id: &PrincipalId,
        expected_version: u64,
        watermark: EpochMs,
    ) -> Result<AccountTransition, IamPgError> {
        let now = self.env.clock().now_ms();
        let current = self.load_account_for_update(principal_id).await?;
        let transition = current.advance_revocation_watermark(expected_version, watermark, now)?;
        self.apply_account_update(&transition, expected_version)
            .await?;

        let sessions_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_SESSIONS_TABLE)?;
        let revoke_sql = format!(
            "UPDATE {sessions_tbl} \
             SET revoked = TRUE, revoked_at = COALESCE(revoked_at, $1) \
             WHERE principal_id = $2 AND issued_at < $3 AND NOT revoked"
        );
        sqlx::query(&revoke_sql)
            .bind(PgTimestamptz::from_epoch_ms(now))
            .bind(principal_id.as_str())
            .bind(PgTimestamptz::from_epoch_ms(watermark))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;

        self.insert_account_audit_event(transition.audit_event())
            .await?;
        Ok(transition)
    }

    /// Binds an external identity provider subject (`(provider, tenant_or_app, external_subject)`)
    /// to an existing local `principal_id`.
    pub async fn bind_external_identity(
        &mut self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
    ) -> Result<(), IamPgError> {
        let now = self.env.clock().now_ms();
        let external_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_EXTERNAL_IDENTITIES_TABLE)?;
        let sql = format!(
            "INSERT INTO {external_tbl} (\
                provider, tenant_or_app, external_subject, principal_id, created_at\
            ) VALUES ($1, $2, $3, $4, $5)"
        );
        let res = sqlx::query(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .bind(principal_id.as_str())
            .bind(PgTimestamptz::from_epoch_ms(now))
            .execute(self.env.conn())
            .await;

        match res {
            Ok(_) => Ok(()),
            Err(err) => match extract_sqlstate(&err) {
                Some(PgSqlState::UniqueViolation) => Err(IamPgError::AlreadyExists {
                    entity: "external_identity",
                }),
                Some(PgSqlState::ForeignKeyViolation) => {
                    Err(IamPgError::NotFound { entity: "account" })
                }
                _ => Err(IamPgError::Pg(PgError::Database(err))),
            },
        }
    }

    /// Resolves an external identity link to its owning local [`PrincipalId`].
    pub async fn resolve_external_identity(
        &mut self,
        link: &ExternalIdentityLink,
    ) -> Result<Option<PrincipalId>, IamPgError> {
        let external_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_EXTERNAL_IDENTITIES_TABLE)?;
        let sql = format!(
            "SELECT principal_id FROM {external_tbl} \
             WHERE provider = $1 AND tenant_or_app = $2 AND external_subject = $3"
        );
        let raw: Option<String> = sqlx::query_scalar(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        raw.map(|id| {
            PrincipalId::parse(&id).map_err(|_| {
                IamPgError::Corrupt(DataIntegrityError::new(
                    IAM_EXTERNAL_IDENTITIES_TABLE,
                    "principal_id",
                    "invalid persisted principal_id",
                ))
            })
        })
        .transpose()
    }

    /// Removes an external identity link, returning `true` if a row was deleted.
    pub async fn unbind_external_identity(
        &mut self,
        link: &ExternalIdentityLink,
    ) -> Result<bool, IamPgError> {
        let external_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_EXTERNAL_IDENTITIES_TABLE)?;
        let sql = format!(
            "DELETE FROM {external_tbl} \
             WHERE provider = $1 AND tenant_or_app = $2 AND external_subject = $3"
        );
        let res = sqlx::query(&sql)
            .bind(link.provider())
            .bind(link.tenant_or_app())
            .bind(link.external_subject())
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(res.rows_affected() == 1)
    }

    async fn load_account_for_update(
        &mut self,
        principal_id: &PrincipalId,
    ) -> Result<AccountRecord, IamPgError> {
        let accounts_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_ACCOUNTS_TABLE)?;
        let sql = format!(
            "SELECT principal_id, principal_kind, status, version, auth_version, \
                    revocation_watermark, created_at, updated_at \
             FROM {accounts_tbl} WHERE principal_id = $1 FOR UPDATE"
        );
        let row: Option<AccountRow> = sqlx::query_as(&sql)
            .bind(principal_id.as_str())
            .fetch_optional(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        let row = row.ok_or(IamPgError::NotFound { entity: "account" })?;
        decode_account_row(row)
    }

    async fn apply_account_update(
        &mut self,
        transition: &AccountTransition,
        expected_version: u64,
    ) -> Result<(), IamPgError> {
        let acct = transition.account();
        let accounts_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_ACCOUNTS_TABLE)?;
        let sql = format!(
            "UPDATE {accounts_tbl} \
             SET status = $1, \
                 version = $2, \
                 auth_version = $3, \
                 revocation_watermark = $4, \
                 updated_at = $5 \
             WHERE principal_id = $6 AND version = $7"
        );
        let res = sqlx::query(&sql)
            .bind(acct.status().as_str())
            .bind(to_pg_i64(acct.version(), "version")?)
            .bind(to_pg_i64(acct.auth_version(), "auth_version")?)
            .bind(
                acct.revocation_watermark()
                    .map(PgTimestamptz::from_epoch_ms),
            )
            .bind(PgTimestamptz::from_epoch_ms(acct.updated_at()))
            .bind(acct.principal_id().as_str())
            .bind(to_pg_i64(expected_version, "expected_version")?)
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        if res.rows_affected() != 1 {
            return Err(IamPgError::Account(AccountError::VersionConflict {
                expected: expected_version,
                actual: acct.version(),
            }));
        }
        Ok(())
    }

    async fn insert_account_audit_event(
        &mut self,
        event: &AccountAuditEvent,
    ) -> Result<(), IamPgError> {
        let event_id = self.env.id_generator().next_uuid_v7(event.occurred_at());
        let correlation_id = self.env.correlation_id().map(str::to_owned);
        let audit_tbl = self
            .env
            .default_schema()
            .qualify_table(IAM_ACCOUNT_AUDIT_EVENTS_TABLE)?;
        let sql = format!(
            "INSERT INTO {audit_tbl} (\
                event_id, principal_id, event_kind, previous_version, new_version, \
                auth_version, status, revocation_watermark, invalidate_sessions, \
                correlation_id, occurred_at\
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        );
        sqlx::query(&sql)
            .bind(event_id)
            .bind(event.principal_id().as_str())
            .bind(event.kind().as_str())
            .bind(to_pg_i64(event.previous_version(), "previous_version")?)
            .bind(to_pg_i64(event.new_version(), "new_version")?)
            .bind(to_pg_i64(event.auth_version(), "auth_version")?)
            .bind(event.status().as_str())
            .bind(
                event
                    .revocation_watermark()
                    .map(PgTimestamptz::from_epoch_ms),
            )
            .bind(event.invalidate_sessions())
            .bind(correlation_id)
            .bind(PgTimestamptz::from_epoch_ms(event.occurred_at()))
            .execute(self.env.conn())
            .await
            .map_err(PgError::Database)?;
        Ok(())
    }
}

pub(crate) fn to_pg_i64(val: u64, field: &'static str) -> Result<i64, IamPgError> {
    i64::try_from(val).map_err(|_| IamPgError::InvalidInput {
        field,
        reason: "value exceeds PostgreSQL BIGINT range".to_owned(),
    })
}

fn decode_account_row(row: AccountRow) -> Result<AccountRecord, IamPgError> {
    let (
        principal_raw,
        kind_raw,
        status_raw,
        version_raw,
        auth_version_raw,
        revocation_watermark,
        created_at,
        updated_at,
    ) = row;
    let principal_id = PrincipalId::parse(&principal_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "principal_id",
            "invalid persisted principal_id",
        ))
    })?;
    let kind = PrincipalKind::parse(&kind_raw).ok_or_else(|| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "principal_kind",
            format!("unrecognized principal_kind `{kind_raw}`"),
        ))
    })?;
    let status = AccountStatus::parse(&status_raw).ok_or_else(|| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "status",
            format!("unrecognized account status `{status_raw}`"),
        ))
    })?;
    let version = u64::try_from(version_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "version",
            "negative persisted version",
        ))
    })?;
    let auth_version = u64::try_from(auth_version_raw).map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "auth_version",
            "negative persisted auth_version",
        ))
    })?;
    AccountRecord::try_from_persisted(
        principal_id,
        kind,
        status,
        version,
        auth_version,
        revocation_watermark.map(PgTimestamptz::as_epoch_ms),
        created_at.as_epoch_ms(),
        updated_at.as_epoch_ms(),
    )
    .map_err(|_| {
        IamPgError::Corrupt(DataIntegrityError::new(
            IAM_ACCOUNTS_TABLE,
            "version",
            "persisted account violates version invariants",
        ))
    })
}

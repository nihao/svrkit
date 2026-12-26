//! Pool-backed SQLite/PostgreSQL IAM adapter implementing [`crate::port`] traits with atomic
//! per-operation transactions.

use svrkit_db::Db;

#[cfg(feature = "access")]
use crate::audit::AuthzAuditRecord;
#[cfg(feature = "identity")]
use crate::identity::{
    IdentityBinding, VerifiedIdentity,
    account::{AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink},
};
#[cfg(any(feature = "identity", feature = "access"))]
use crate::port::IamStoreError;
#[cfg(feature = "identity")]
use crate::port::{
    AccountStore, NewSession, RefreshRotationOutcome, RotateRefreshCommand, SessionStore,
};
#[cfg(feature = "access")]
use crate::port::{AuditSink, GrantStore, OwnedPrincipalSnapshot};
#[cfg(any(feature = "identity", feature = "access"))]
use crate::principal::PrincipalId;
#[cfg(feature = "identity")]
use crate::principal::{PrincipalKind, PrincipalSource};
#[cfg(feature = "identity")]
use svrkit_core::EpochMs;

#[cfg(feature = "identity")]
use super::identity::{NewSqlSession, SqlRefreshOutcome};
#[cfg(any(feature = "identity", feature = "access"))]
use super::store::SqlIamError;
use super::store::SqlIamStore;

/// Pool-backed SQLite/PostgreSQL IAM adapter implementing [`AccountStore`], [`SessionStore`],
/// [`GrantStore`], and [`AuditSink`] with atomic per-operation transactions.
#[derive(Debug, Clone)]
pub struct SqlIamPoolStore {
    db: Db,
    store: SqlIamStore,
}

impl SqlIamPoolStore {
    #[must_use]
    pub const fn new(db: Db) -> Self {
        Self {
            db,
            store: SqlIamStore::new(),
        }
    }

    #[must_use]
    pub const fn db(&self) -> &Db {
        &self.db
    }

    #[must_use]
    pub const fn store(&self) -> &SqlIamStore {
        &self.store
    }
}

#[cfg(feature = "identity")]
impl AccountStore for SqlIamPoolStore {
    async fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let out = self
            .store
            .create_account(&mut tx, principal_id, kind, now)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(out)
    }

    async fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlIamError::from)?;
        Ok(self.store.load_account(&mut tx, principal_id).await?)
    }

    async fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let out = self
            .store
            .update_account_status(&mut tx, principal_id, expected_version, next, now)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(out)
    }

    async fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let out = self
            .store
            .invalidate_account_credentials(&mut tx, principal_id, expected_version, now)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(out)
    }

    async fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> Result<(), IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        self.store
            .bind_external_identity(&mut tx, link, principal_id, now)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(())
    }

    async fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlIamError::from)?;
        let Some(pid) = self.store.resolve_external_identity(&mut tx, link).await? else {
            return Ok(None);
        };
        Ok(self.store.load_account(&mut tx, &pid).await?)
    }
}

#[cfg(feature = "identity")]
impl SessionStore for SqlIamPoolStore {
    async fn insert_session(&self, session: &NewSession) -> Result<(), IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let binding = session.binding();
        self.store
            .insert_session(
                &mut tx,
                &NewSqlSession {
                    session_id: &session.session_id,
                    principal_id: &session.principal_id,
                    binding,
                    auth_version: session.auth_version,
                    access_token_hash: &session.access_token_hash,
                    refresh_token_hash: session.refresh_token_hash.as_deref(),
                    issued_at: session.issued_at,
                    access_expires_at: session.access_expires_at,
                    refresh_expires_at: session.refresh_expires_at,
                    absolute_expires_at: session.absolute_expires_at,
                },
            )
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(())
    }

    async fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, IamStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlIamError::from)?;
        Ok(self
            .store
            .verify_access_token_hash(&mut tx, access_token_hash, expected_binding, source, now)
            .await?)
    }

    async fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> Result<RefreshRotationOutcome, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let outcome = self
            .store
            .rotate_refresh_token_hash(
                &mut tx,
                cmd.presented_refresh_hash,
                cmd.next_access_hash,
                cmd.next_refresh_hash,
                cmd.expected_binding,
                cmd.policy,
                cmd.now,
            )
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;

        Ok(match outcome {
            SqlRefreshOutcome::Rotated {
                session_id,
                principal_id,
                auth_version,
                access_expires_at,
                refresh_expires_at,
            } => RefreshRotationOutcome::Rotated {
                session_id,
                principal_id,
                auth_version,
                access_expires_at,
                refresh_expires_at,
            },
            SqlRefreshOutcome::FamilyRevoked {
                session_id,
                principal_id,
            } => RefreshRotationOutcome::FamilyRevoked {
                session_id,
                principal_id,
            },
        })
    }

    async fn revoke_session(&self, session_id: &str, now: EpochMs) -> Result<bool, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let revoked = self.store.revoke_session(&mut tx, session_id, now).await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(revoked)
    }

    async fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> Result<u64, IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        let count = self
            .store
            .revoke_all_account_sessions(&mut tx, principal_id, revoked_at)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }
}

#[cfg(feature = "access")]
impl AuditSink for SqlIamPoolStore {
    async fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        self.store
            .insert_authz_audit_event(&mut tx, event_id, record)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(())
    }

    async fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> Result<Vec<(String, AuthzAuditRecord)>, IamStoreError> {
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut tx = self.db.begin_read().await.map_err(SqlIamError::from)?;
        Ok(self
            .store
            .list_authz_audit_events_for_actor(&mut tx, actor_id, limit_i64)
            .await?)
    }
}

#[cfg(feature = "access")]
impl GrantStore for SqlIamPoolStore {
    async fn load_principal_snapshot(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<OwnedPrincipalSnapshot>, IamStoreError> {
        let mut tx = self.db.begin_read().await.map_err(SqlIamError::from)?;
        Ok(self
            .store
            .load_principal_snapshot(&mut tx, principal_id)
            .await?)
    }

    async fn replace_principal_grants(
        &self,
        snapshot: OwnedPrincipalSnapshot,
    ) -> Result<(), IamStoreError> {
        let mut tx = self.db.begin().await.map_err(SqlIamError::from)?;
        self.store
            .replace_principal_grants(&mut tx, &snapshot)
            .await?;
        tx.commit().await.map_err(SqlIamError::from)?;
        Ok(())
    }
}

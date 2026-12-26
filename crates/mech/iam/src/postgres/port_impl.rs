//! Atomic [`crate::port`] trait implementations backed by [`svrkit_postgres::sqlx::PgPool`].
//!
//! Each mutating port call manages its own PostgreSQL transaction internally (including committing
//! RFC 9700 replay revocation before returning `RefreshRotationOutcome::FamilyRevoked`) so no
//! database transaction is ever leaked across caller `.await` points.

use svrkit_core::RetryClass;
use svrkit_postgres::sqlx::PgPool;

use crate::port::IamStoreError;

#[cfg(feature = "access")]
use crate::port::AuditSink;
#[cfg(feature = "identity")]
use crate::port::{
    AccountStore, NewSession, RefreshRotationOutcome, RotateRefreshCommand, SessionStore,
};
#[cfg(feature = "access")]
use crate::proto::audit::AuthzAuditRecord;
#[cfg(feature = "identity")]
use crate::proto::identity::{
    IdentityBinding, VerifiedIdentity,
    account::{AccountRecord, AccountStatus, AccountTransition, ExternalIdentityLink},
};
#[cfg(feature = "identity")]
use crate::proto::principal::{PrincipalId, PrincipalKind, PrincipalSource};
#[cfg(feature = "identity")]
use svrkit_core::EpochMs;
#[cfg(feature = "access")]
use uuid::Uuid;

#[cfg(feature = "identity")]
use super::{NewPgSession, PgRefreshOutcome};
use super::{PgIamError, PgIamStore};

impl From<PgIamError> for IamStoreError {
    fn from(err: PgIamError) -> Self {
        match err {
            PgIamError::InvalidSchema { reason } => Self::internal(reason),
            PgIamError::InvalidInput { field } => Self::InvalidInput { field },
            PgIamError::NotFound { entity } => Self::NotFound { entity },
            PgIamError::AlreadyExists { entity } => Self::AlreadyExists { entity },
            #[cfg(feature = "identity")]
            PgIamError::Account(err) => Self::Account(err),
            #[cfg(feature = "identity")]
            PgIamError::Identity(err) => Self::Identity(err),
            #[cfg(feature = "identity")]
            PgIamError::Session(err) => Self::Session(err),
            PgIamError::Corrupt(fact) => Self::Corrupt(fact),
            PgIamError::Database(raw) => match svrkit_postgres::classify_sqlx_error(&raw) {
                RetryClass::Transient => Self::unavailable(raw.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(raw.to_string())
                }
            },
        }
    }
}

/// Pool-backed PostgreSQL IAM adapter implementing [`AccountStore`], [`SessionStore`], and
/// [`AuditSink`] with atomic per-operation transactions.
#[derive(Debug, Clone)]
pub struct PgIamPoolStore {
    pool: PgPool,
    store: PgIamStore,
}

impl PgIamPoolStore {
    /// Wraps `pool` and schema-qualified `store` for atomic port operations.
    #[must_use]
    pub const fn new(pool: PgPool, store: PgIamStore) -> Self {
        Self { pool, store }
    }

    /// Borrows the underlying [`PgPool`].
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Borrows the underlying schema-qualified [`PgIamStore`].
    #[must_use]
    pub const fn store(&self) -> &PgIamStore {
        &self.store
    }
}

#[cfg(feature = "identity")]
impl AccountStore for PgIamPoolStore {
    async fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        let out = self
            .store
            .create_account(&mut tx, principal_id, kind, now)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(out)
    }

    async fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        self.store
            .load_account(&self.pool, principal_id)
            .await
            .map_err(IamStoreError::from)
    }

    async fn update_account_status(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        next: AccountStatus,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        let out = self
            .store
            .update_account_status(&mut tx, principal_id, expected_version, next, now)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(out)
    }

    async fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        let out = self
            .store
            .invalidate_account_credentials(&mut tx, principal_id, expected_version, now)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(out)
    }

    async fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> Result<(), IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        self.store
            .bind_external_identity(&mut tx, link, principal_id, now)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(())
    }

    async fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let Some(pid) = self
            .store
            .resolve_external_identity(&self.pool, link)
            .await?
        else {
            return Ok(None);
        };
        self.store
            .load_account(&self.pool, &pid)
            .await
            .map_err(IamStoreError::from)
    }
}

#[cfg(feature = "identity")]
impl SessionStore for PgIamPoolStore {
    async fn insert_session(&self, session: &NewSession) -> Result<(), IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        self.store
            .insert_session(
                &mut tx,
                &NewPgSession {
                    session_id: &session.session_id,
                    principal_id: &session.principal_id,
                    binding: session.binding(),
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
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(())
    }

    async fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, IamStoreError> {
        self.store
            .verify_access_token_hash(&self.pool, access_token_hash, expected_binding, source, now)
            .await
            .map_err(IamStoreError::from)
    }

    async fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> Result<RefreshRotationOutcome, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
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
        // Commit BOTH `Rotated` and `FamilyRevoked` so RFC 9700 replay revocation persists.
        tx.commit().await.map_err(PgIamError::Database)?;

        Ok(match outcome {
            PgRefreshOutcome::Rotated {
                session_id,
                principal_id,
                access_expires_at,
                refresh_expires_at,
                ..
            } => {
                let auth_version = self
                    .store
                    .load_account(&self.pool, &principal_id)
                    .await?
                    .map_or(1, |a| a.auth_version);
                RefreshRotationOutcome::Rotated {
                    session_id,
                    principal_id,
                    auth_version,
                    access_expires_at,
                    refresh_expires_at,
                }
            }
            PgRefreshOutcome::FamilyRevoked {
                session_id,
                principal_id,
                ..
            } => RefreshRotationOutcome::FamilyRevoked {
                session_id,
                principal_id,
            },
        })
    }

    async fn revoke_session(
        &self,
        session_id: &str,
        revoked_at: EpochMs,
    ) -> Result<bool, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        let revoked = self
            .store
            .revoke_session(&mut tx, session_id, revoked_at)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(revoked)
    }

    async fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> Result<u64, IamStoreError> {
        let mut tx = self.pool.begin().await.map_err(PgIamError::Database)?;
        let count = self
            .store
            .revoke_all_account_sessions(&mut tx, principal_id, revoked_at)
            .await?;
        tx.commit().await.map_err(PgIamError::Database)?;
        Ok(count)
    }
}

#[cfg(feature = "access")]
impl AuditSink for PgIamPoolStore {
    async fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), IamStoreError> {
        let uuid = Uuid::parse_str(event_id)
            .map_err(|_| IamStoreError::InvalidInput { field: "event_id" })?;
        self.store
            .insert_authz_audit_event(&self.pool, uuid, record)
            .await
            .map_err(IamStoreError::from)
    }

    async fn list_authz_events_for_actor(
        &self,
        actor_id: &str,
        limit: usize,
    ) -> Result<Vec<(String, AuthzAuditRecord)>, IamStoreError> {
        let limit_i64 =
            i64::try_from(limit).map_err(|_| IamStoreError::InvalidInput { field: "limit" })?;
        let rows = self
            .store
            .list_authz_audit_events_for_actor(&self.pool, actor_id, limit_i64)
            .await?;
        Ok(rows
            .into_iter()
            .map(|(id, rec)| (id.to_string(), rec))
            .collect())
    }
}

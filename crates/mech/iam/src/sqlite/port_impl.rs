//! Atomic [`crate::port`] trait implementations backed by [`svrkit_sqlite::SqlitePool`].
//!
//! Each mutating port call opens, executes, and commits (or rolls back on error) its own SQLite
//! `IMMEDIATE` transaction inside `SqlitePool::write_tx_async` so no database transaction is ever
//! held across a caller `.await` boundary.

use svrkit_core::{ClassifyRetry as _, RetryClass};
use svrkit_sqlite::SqlitePool;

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

#[cfg(feature = "identity")]
use super::{NewSqliteSession, SqliteRefreshOutcome};
use super::{SqliteIamError, SqliteIamStore};

impl From<SqliteIamError> for IamStoreError {
    fn from(err: SqliteIamError) -> Self {
        match err {
            #[cfg(feature = "identity")]
            SqliteIamError::Account(err) => Self::Account(err),
            #[cfg(feature = "identity")]
            SqliteIamError::Identity(err) => Self::Identity(err),
            #[cfg(feature = "identity")]
            SqliteIamError::Session(err) => Self::Session(err),
            SqliteIamError::NotFound { entity } => Self::NotFound { entity },
            SqliteIamError::AlreadyExists { entity } => Self::AlreadyExists { entity },
            SqliteIamError::InvalidInput { field } => Self::InvalidInput { field },
            SqliteIamError::Corrupt(fact) => Self::Corrupt(fact),
            SqliteIamError::Sqlite(err) => match err.retry_class() {
                RetryClass::Transient => Self::unavailable(err.to_string()),
                RetryClass::Permanent | RetryClass::UnknownOutcome => {
                    Self::internal(err.to_string())
                }
            },
        }
    }
}

/// Pool-backed SQLite IAM adapter implementing [`AccountStore`], [`SessionStore`], and
/// [`AuditSink`] with atomic per-operation transactions.
#[derive(Debug, Clone)]
pub struct SqliteIamPoolStore {
    pool: SqlitePool,
    store: SqliteIamStore,
}

impl SqliteIamPoolStore {
    /// Wraps `pool` with [`SqliteIamStore`] for atomic port operations.
    #[must_use]
    pub const fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            store: SqliteIamStore::new(),
        }
    }

    /// Borrows the underlying [`SqlitePool`].
    #[must_use]
    pub const fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Borrows the stateless [`SqliteIamStore`].
    #[must_use]
    pub const fn store(&self) -> &SqliteIamStore {
        &self.store
    }
}

#[cfg(feature = "identity")]
impl AccountStore for SqliteIamPoolStore {
    async fn create_account(
        &self,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let store = self.store;
        self.pool
            .write_tx_async(move |tx| store.create_account(tx, principal_id, kind, now))
            .await
            .map_err(IamStoreError::from)
    }

    async fn load_account(
        &self,
        principal_id: &PrincipalId,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let store = self.store;
        let pid = principal_id.clone();
        self.pool
            .read_async(move |conn| store.load_account(conn, &pid))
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
        let store = self.store;
        let pid = principal_id.clone();
        self.pool
            .write_tx_async(move |tx| {
                store.update_account_status(tx, &pid, expected_version, next, now)
            })
            .await
            .map_err(IamStoreError::from)
    }

    async fn invalidate_account_credentials(
        &self,
        principal_id: &PrincipalId,
        expected_version: u64,
        now: EpochMs,
    ) -> Result<AccountTransition, IamStoreError> {
        let store = self.store;
        let pid = principal_id.clone();
        self.pool
            .write_tx_async(move |tx| {
                store.invalidate_account_credentials(tx, &pid, expected_version, now)
            })
            .await
            .map_err(IamStoreError::from)
    }

    async fn bind_external_identity(
        &self,
        principal_id: &PrincipalId,
        link: &ExternalIdentityLink,
        now: EpochMs,
    ) -> Result<(), IamStoreError> {
        let store = self.store;
        let pid = principal_id.clone();
        let link = link.clone();
        self.pool
            .write_tx_async(move |tx| store.bind_external_identity(tx, &link, &pid, now))
            .await
            .map_err(IamStoreError::from)
    }

    async fn resolve_external_identity(
        &self,
        link: &ExternalIdentityLink,
    ) -> Result<Option<AccountRecord>, IamStoreError> {
        let store = self.store;
        let link = link.clone();
        self.pool
            .read_async(move |conn| {
                let Some(pid) = store.resolve_external_identity(conn, &link)? else {
                    return Ok(None);
                };
                store.load_account(conn, &pid)
            })
            .await
            .map_err(IamStoreError::from)
    }
}

#[cfg(feature = "identity")]
impl SessionStore for SqliteIamPoolStore {
    async fn insert_session(&self, session: &NewSession) -> Result<(), IamStoreError> {
        let store = self.store;
        let session = session.clone();
        self.pool
            .write_tx_async(move |tx| {
                let binding = session.binding();
                store.insert_session(
                    tx,
                    &NewSqliteSession {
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
            })
            .await
            .map_err(IamStoreError::from)
    }

    async fn verify_access_token_hash(
        &self,
        access_token_hash: &str,
        expected_binding: IdentityBinding<'_>,
        source: PrincipalSource,
        now: EpochMs,
    ) -> Result<VerifiedIdentity, IamStoreError> {
        let store = self.store;
        let hash = access_token_hash.to_owned();
        let issuer = expected_binding.issuer.to_owned();
        let application = expected_binding.application.to_owned();
        let environment = expected_binding.environment.to_owned();
        self.pool
            .read_async(move |conn| {
                let binding = IdentityBinding::new(&issuer, &application, &environment);
                store.verify_access_token_hash(conn, &hash, binding, source, now)
            })
            .await
            .map_err(IamStoreError::from)
    }

    async fn rotate_refresh_token_hash(
        &self,
        cmd: &RotateRefreshCommand<'_>,
    ) -> Result<RefreshRotationOutcome, IamStoreError> {
        let store = self.store;
        let presented = cmd.presented_refresh_hash.to_owned();
        let next_access = cmd.next_access_hash.to_owned();
        let next_refresh = cmd.next_refresh_hash.to_owned();
        let issuer = cmd.expected_binding.issuer.to_owned();
        let application = cmd.expected_binding.application.to_owned();
        let environment = cmd.expected_binding.environment.to_owned();
        let now = cmd.now;
        let policy = cmd.policy;

        let outcome = self
            .pool
            .write_tx_async(move |tx| {
                let binding = IdentityBinding::new(&issuer, &application, &environment);
                store.rotate_refresh_token_hash(
                    tx,
                    &presented,
                    &next_access,
                    &next_refresh,
                    binding,
                    policy,
                    now,
                )
            })
            .await
            .map_err(IamStoreError::from)?;

        Ok(match outcome {
            SqliteRefreshOutcome::Rotated {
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
            SqliteRefreshOutcome::FamilyRevoked {
                session_id,
                principal_id,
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
        let store = self.store;
        let sid = session_id.to_owned();
        self.pool
            .write_tx_async(move |tx| store.revoke_session(tx, &sid, revoked_at))
            .await
            .map_err(IamStoreError::from)
    }

    async fn revoke_all_account_sessions(
        &self,
        principal_id: &PrincipalId,
        revoked_at: EpochMs,
    ) -> Result<u64, IamStoreError> {
        let store = self.store;
        let pid = principal_id.clone();
        self.pool
            .write_tx_async(move |tx| store.revoke_all_account_sessions(tx, &pid, revoked_at))
            .await
            .map(|count| count as u64)
            .map_err(IamStoreError::from)
    }
}

#[cfg(feature = "access")]
impl AuditSink for SqliteIamPoolStore {
    async fn record_authz_event(
        &self,
        event_id: &str,
        record: &AuthzAuditRecord,
    ) -> Result<(), IamStoreError> {
        let store = self.store;
        let event_id = event_id.to_owned();
        let record = record.clone();
        self.pool
            .write_tx_async(move |tx| store.insert_authz_audit_event(tx, &event_id, &record))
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
        let store = self.store;
        let actor_id = actor_id.to_owned();
        self.pool
            .read_async(move |conn| {
                store.list_authz_audit_events_for_actor(conn, &actor_id, limit_i64)
            })
            .await
            .map_err(IamStoreError::from)
    }
}

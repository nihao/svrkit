//! Host transaction context ([`SqliteTxContext`]) implementing [`svrkit_sqlite::SqliteTxEnv`]
//! plus `Deref<Target = sqlx::SqliteConnection>` and `DerefMut`.

use std::ops::{Deref, DerefMut};

use sqlx::SqliteConnection;
use svrkit_core::{Clock, IdGenerator, PrincipalId};
use svrkit_sqlite::{SqliteError, SqlitePoolHandle, SqliteTx, SqliteTxEnv};
use svrkit_tower::RequestContext;

/// Host-level SQLite transaction context implementing [`SqliteTxEnv`] so any blanket extension
/// (such as [`svrkit_sqlite::SqliteOutboxTxExt`]) composes atomically inside a single SQLite
/// transaction alongside application SQL queries.
pub struct SqliteTxContext<'tx> {
    inner: SqliteTx<'tx>,
}

impl<'tx> SqliteTxContext<'tx> {
    /// Wraps an existing [`SqliteTx`].
    #[must_use]
    pub const fn new(inner: SqliteTx<'tx>) -> Self {
        Self { inner }
    }

    /// Consumes this wrapper and returns the inner [`SqliteTx`].
    #[must_use]
    pub fn into_inner(self) -> SqliteTx<'tx> {
        self.inner
    }

    /// Commits the underlying SQLite transaction, escalating ambiguous commit errors to
    /// [`SqliteError::UnknownCommitOutcome`].
    pub async fn commit(self) -> Result<(), SqliteError> {
        self.inner.commit().await
    }

    /// Explicitly rolls back the underlying SQLite transaction.
    pub async fn rollback(self) -> Result<(), SqliteError> {
        self.inner.rollback().await
    }
}

impl SqliteTxContext<'static> {
    /// Begins a serialized read-write [`SqliteTxContext`] (`BEGIN IMMEDIATE`) from `pool`.
    pub async fn begin(pool: &SqlitePoolHandle) -> Result<Self, SqliteError> {
        Ok(Self {
            inner: pool.begin().await?,
        })
    }

    /// Begins a serialized read-write [`SqliteTxContext`] (`BEGIN IMMEDIATE`) bound to an HTTP
    /// [`RequestContext`] (correlation ID) and optional authenticated [`PrincipalId`].
    pub async fn begin_for_request(
        pool: &SqlitePoolHandle,
        request_ctx: Option<&RequestContext>,
        principal: Option<PrincipalId>,
    ) -> Result<Self, SqliteError> {
        let corr = request_ctx.map(RequestContext::correlation_id);
        let tx = pool.begin_with_context(principal, corr).await?;
        Ok(Self { inner: tx })
    }

    /// Begins a read-only snapshot [`SqliteTxContext`] (`BEGIN DEFERRED` on the `query_only = ON`
    /// reader pool).
    pub async fn begin_read(pool: &SqlitePoolHandle) -> Result<Self, SqliteError> {
        Ok(Self {
            inner: pool.begin_read().await?,
        })
    }
}

impl Deref for SqliteTxContext<'_> {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for SqliteTxContext<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl SqliteTxEnv for SqliteTxContext<'_> {
    fn conn(&mut self) -> &mut SqliteConnection {
        self.inner.conn()
    }

    fn clock(&self) -> &dyn Clock {
        self.inner.clock()
    }

    fn id_generator(&self) -> &dyn IdGenerator {
        self.inner.id_generator()
    }

    fn principal(&self) -> Option<&PrincipalId> {
        self.inner.principal()
    }

    fn correlation_id(&self) -> Option<&str> {
        self.inner.correlation_id()
    }
}

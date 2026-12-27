//! Host transaction context ([`PgTxContext`]) implementing [`svrkit_pg::PgTxEnv`] plus
//! `Deref<Target = sqlx::PgConnection>` and `DerefMut`.

use std::ops::{Deref, DerefMut};

use sqlx::PgConnection;
use svrkit_core::{Clock, IdGenerator, PrincipalId};
use svrkit_pg::{PgError, PgPoolHandle, PgSchema, PgTx, PgTxEnv, PgTxIsolation};
use svrkit_tower::RequestContext;

/// Host-level PostgreSQL transaction context implementing [`PgTxEnv`] so any mechanism blanket
/// extension (such as `svrkit_workflow::PgWorkflowTxExt`) composes atomically inside a single
/// PostgreSQL transaction alongside application SQL queries.
pub struct PgTxContext<'tx> {
    inner: PgTx<'tx>,
}

impl<'tx> PgTxContext<'tx> {
    /// Wraps an existing [`PgTx`].
    #[must_use]
    pub const fn new(inner: PgTx<'tx>) -> Self {
        Self { inner }
    }

    /// Consumes this wrapper and returns the inner [`PgTx`].
    #[must_use]
    pub fn into_inner(self) -> PgTx<'tx> {
        self.inner
    }

    /// Commits the underlying PostgreSQL transaction, escalating ambiguous commit errors to
    /// [`PgError::UnknownCommitOutcome`].
    pub async fn commit(self) -> Result<(), PgError> {
        self.inner.commit().await
    }

    /// Explicitly rolls back the underlying PostgreSQL transaction.
    pub async fn rollback(self) -> Result<(), PgError> {
        self.inner.rollback().await
    }
}

impl PgTxContext<'static> {
    /// Begins a read-write [`PgTxContext`] from `pool` at [`PgTxIsolation::ReadCommitted`].
    pub async fn begin(pool: &PgPoolHandle) -> Result<Self, PgError> {
        Ok(Self {
            inner: pool.begin().await?,
        })
    }

    /// Begins a read-write [`PgTxContext`] bound to an HTTP [`RequestContext`] (correlation ID)
    /// and optional authenticated [`PrincipalId`].
    pub async fn begin_for_request(
        pool: &PgPoolHandle,
        isolation: PgTxIsolation,
        request_ctx: Option<&RequestContext>,
        principal: Option<PrincipalId>,
    ) -> Result<Self, PgError> {
        let corr = request_ctx.map(RequestContext::correlation_id);
        let tx = pool
            .begin_with_isolation(isolation, principal, corr)
            .await?;
        Ok(Self { inner: tx })
    }

    /// Begins a `REPEATABLE READ READ ONLY` snapshot [`PgTxContext`].
    pub async fn begin_read(pool: &PgPoolHandle) -> Result<Self, PgError> {
        Ok(Self {
            inner: pool.begin_read().await?,
        })
    }
}

impl Deref for PgTxContext<'_> {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl DerefMut for PgTxContext<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl PgTxEnv for PgTxContext<'_> {
    fn conn(&mut self) -> &mut PgConnection {
        self.inner.conn()
    }

    fn default_schema(&self) -> &PgSchema {
        self.inner.default_schema()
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

//! Capability-inverted PostgreSQL transaction environment ([`PgTxEnv`]) and concrete [`PgTx`].

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use sqlx::{PgConnection, Postgres, Transaction};
use svrkit_core::runtime::{EpochClock, OsIdGenerator};
use svrkit_core::{Clock, IdGenerator, PrincipalId};

use crate::pg::error::PgError;
use crate::pg::schema::PgSchema;

/// PostgreSQL transaction isolation level for explicit transaction boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PgTxIsolation {
    #[default]
    ReadCommitted,
    RepeatableRead,
    Serializable,
}

impl PgTxIsolation {
    #[must_use]
    pub const fn begin_write_sql(self) -> &'static str {
        match self {
            Self::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE",
            Self::RepeatableRead => "BEGIN ISOLATION LEVEL REPEATABLE READ READ WRITE",
            Self::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE READ WRITE",
        }
    }

    #[must_use]
    pub const fn begin_read_sql(self) -> &'static str {
        match self {
            Self::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY",
            Self::RepeatableRead => "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY",
            Self::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE READ ONLY",
        }
    }
}

/// Capability-inverted transaction environment implemented by host transaction contexts
/// (`PgTx`, `svrkit_kit_pg::PgTxContext`) and extended by mechanism crates via blanket traits
/// (`pub trait PgWorkflowTxExt: PgTxEnv`).
pub trait PgTxEnv: Send {
    /// Borrows the active PostgreSQL transaction connection.
    fn conn(&mut self) -> &mut PgConnection;

    /// Returns the validated default schema used to qualify SQL table names (`"<schema>".<table>`).
    fn default_schema(&self) -> &PgSchema;

    /// Returns the injected wall-clock time source.
    fn clock(&self) -> &dyn Clock;

    /// Returns the injected UUIDv7 identifier generator.
    fn id_generator(&self) -> &dyn IdGenerator;

    /// Returns the authenticated actor principal bound to this transaction, if any.
    fn principal(&self) -> Option<&PrincipalId>;

    /// Returns the correlation identifier bound to this transaction, if any.
    fn correlation_id(&self) -> Option<&str>;
}

/// Concrete PostgreSQL transaction carrying [`PgSchema`], [`EpochClock`], [`IdGenerator`],
/// optional [`PrincipalId`], and optional correlation ID.
pub struct PgTx<'c> {
    tx: Transaction<'c, Postgres>,
    default_schema: PgSchema,
    clock: EpochClock,
    id_generator: Arc<dyn IdGenerator>,
    principal: Option<PrincipalId>,
    correlation_id: Option<String>,
}

impl<'c> PgTx<'c> {
    /// Wraps an open `sqlx::Transaction<'c, Postgres>` with capability dependencies.
    #[must_use]
    pub fn new(
        tx: Transaction<'c, Postgres>,
        default_schema: PgSchema,
        clock: EpochClock,
        id_generator: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            tx,
            default_schema,
            clock,
            id_generator,
            principal: None,
            correlation_id: None,
        }
    }

    /// Creates a [`PgTx`] using the default OS UUIDv7 generator.
    #[must_use]
    pub fn with_os_ids(
        tx: Transaction<'c, Postgres>,
        default_schema: PgSchema,
        clock: EpochClock,
    ) -> Self {
        Self::new(tx, default_schema, clock, Arc::new(OsIdGenerator::new()))
    }

    /// Binds an authenticated [`PrincipalId`] to this transaction.
    #[must_use]
    pub fn with_principal(mut self, principal: PrincipalId) -> Self {
        self.principal = Some(principal);
        self
    }

    /// Binds an optional correlation ID to this transaction.
    #[must_use]
    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(correlation_id.into());
        self
    }

    /// Commits the transaction, escalating ambiguous commit errors to
    /// [`PgError::UnknownCommitOutcome`].
    pub async fn commit(self) -> Result<(), PgError> {
        self.tx.commit().await.map_err(PgError::from_commit_error)
    }

    /// Explicitly rolls back the transaction (dropping [`PgTx`] also rolls back automatically).
    pub async fn rollback(self) -> Result<(), PgError> {
        self.tx.rollback().await.map_err(PgError::Database)
    }
}

impl Deref for PgTx<'_> {
    type Target = PgConnection;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl DerefMut for PgTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

impl PgTxEnv for PgTx<'_> {
    fn conn(&mut self) -> &mut PgConnection {
        &mut self.tx
    }

    fn default_schema(&self) -> &PgSchema {
        &self.default_schema
    }

    fn clock(&self) -> &dyn Clock {
        &self.clock
    }

    fn id_generator(&self) -> &dyn IdGenerator {
        self.id_generator.as_ref()
    }

    fn principal(&self) -> Option<&PrincipalId> {
        self.principal.as_ref()
    }

    fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_deref()
    }
}

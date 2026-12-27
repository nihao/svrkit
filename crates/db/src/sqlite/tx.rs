//! Capability-inverted SQLite transaction environment ([`SqliteTxEnv`]) and concrete [`SqliteTx`].

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use sqlx::{Sqlite, SqliteConnection, Transaction};
use svrkit_core::runtime::{EpochClock, OsIdGenerator};
use svrkit_core::{Clock, IdGenerator, PrincipalId};

use crate::sqlite::error::SqliteError;

/// Capability-inverted transaction environment implemented by [`SqliteTx`] and host transaction
/// wrappers, extended by infrastructure and mechanism crates via blanket traits
/// (such as `svrkit_outbox::SqliteOutboxTxExt`).
pub trait SqliteTxEnv: Send {
    /// Borrows the active SQLite transaction connection.
    fn conn(&mut self) -> &mut SqliteConnection;

    /// Returns the injected wall-clock time source.
    fn clock(&self) -> &dyn Clock;

    /// Returns the injected UUIDv7 identifier generator.
    fn id_generator(&self) -> &dyn IdGenerator;

    /// Returns the authenticated actor principal bound to this transaction, if any.
    fn principal(&self) -> Option<&PrincipalId>;

    /// Returns the correlation identifier bound to this transaction, if any.
    fn correlation_id(&self) -> Option<&str>;
}

/// Concrete SQLite transaction carrying [`EpochClock`], [`IdGenerator`], optional [`PrincipalId`],
/// and optional correlation ID.
pub struct SqliteTx<'c> {
    tx: Transaction<'c, Sqlite>,
    clock: EpochClock,
    id_generator: Arc<dyn IdGenerator>,
    principal: Option<PrincipalId>,
    correlation_id: Option<String>,
}

impl<'c> SqliteTx<'c> {
    /// Wraps an open `sqlx::Transaction<'c, Sqlite>` with capability dependencies.
    #[must_use]
    pub fn new(
        tx: Transaction<'c, Sqlite>,
        clock: EpochClock,
        id_generator: Arc<dyn IdGenerator>,
    ) -> Self {
        Self {
            tx,
            clock,
            id_generator,
            principal: None,
            correlation_id: None,
        }
    }

    /// Creates a [`SqliteTx`] using the default OS UUIDv7 generator.
    #[must_use]
    pub fn with_os_ids(tx: Transaction<'c, Sqlite>, clock: EpochClock) -> Self {
        Self::new(tx, clock, Arc::new(OsIdGenerator::new()))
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
    /// [`SqliteError::UnknownCommitOutcome`].
    pub async fn commit(self) -> Result<(), SqliteError> {
        self.tx
            .commit()
            .await
            .map_err(SqliteError::from_commit_error)
    }

    /// Explicitly rolls back the transaction (dropping [`SqliteTx`] also rolls back automatically).
    pub async fn rollback(self) -> Result<(), SqliteError> {
        self.tx.rollback().await.map_err(SqliteError::Database)
    }
}

impl Deref for SqliteTx<'_> {
    type Target = SqliteConnection;

    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl DerefMut for SqliteTx<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.tx
    }
}

impl SqliteTxEnv for SqliteTx<'_> {
    fn conn(&mut self) -> &mut SqliteConnection {
        &mut self.tx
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

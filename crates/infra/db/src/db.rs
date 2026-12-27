//! Unified [`Db`] handle and transactional [`DbTx`] spanning SQLite WAL/`:memory:` and hardened
//! PostgreSQL pools.

use std::fmt;
#[cfg(feature = "sqlite")]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde::{Serialize, de::DeserializeOwned};
use svrkit_config::ConfigIssues;
use svrkit_core::{
    BoxFuture, Clock as _, IdempotencyKey, IdempotencyReceipt, IdempotencyScope,
    IdempotentExecution, compute_payload_sha256_bytes,
};
use svrkit_runtime::{EpochClock, ReadinessRegistrationError, ReadinessRegistry};

use crate::backend::{DbBackend, DbExecResult, WriteLockWaitStats};
use crate::config::DbConfig;
#[cfg(feature = "postgres")]
use crate::config::PgPoolConfig;
#[cfg(feature = "sqlite")]
use crate::config::SqlitePoolConfig;
use crate::error::DbError;
use crate::idempotency::DbIdempotencyStore;
use crate::migrations::{
    AppliedMigration, Migration, MigrationReport, apply_migrations_in_tx, load_applied_migrations,
};
#[cfg(feature = "postgres")]
use crate::postgres::{PgHandle, RuntimeRolePolicy};
use crate::retry::{TxIsolation, TxReplayability};
#[cfg(feature = "sqlite")]
use crate::sqlite::SqliteHandle;
use crate::types::{DbQuery, DbRow, FromDbColumn, FromDbRow};

enum DbInner {
    #[cfg(feature = "sqlite")]
    Sqlite(SqliteHandle),
    #[cfg(feature = "postgres")]
    Postgres(Box<PgHandle>),
    #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
    #[expect(
        dead_code,
        reason = "placeholder variant when compiling svrkit-db with --no-default-features"
    )]
    Unconfigured(EpochClock),
}

/// Cloneable unified database pool handle transparently abstracting SQLite (`1 IMMEDIATE` writer
/// and `N query_only` WAL readers, or single keep-alive `:memory:` connection) and hardened
/// PostgreSQL (`SET search_path = pg_catalog, "{app_schema}"`).
#[derive(Clone)]
pub struct Db {
    inner: Arc<DbInner>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db")
            .field("backend", &self.backend())
            .field("in_memory", &self.is_in_memory())
            .finish()
    }
}

impl Db {
    /// Connects to either SQLite or PostgreSQL based on `config.url`, validating `config` up front.
    pub async fn connect(config: &DbConfig) -> Result<Self, DbError> {
        Self::connect_with_clock(config, EpochClock::system()).await
    }

    /// Connects using an explicit [`EpochClock`] (e.g. fixed clock in deterministic tests).
    pub async fn connect_with_clock(config: &DbConfig, clock: EpochClock) -> Result<Self, DbError> {
        let mut issues = ConfigIssues::new();
        config.validate(&mut issues);
        issues
            .into_result()
            .map_err(|err| DbError::InvalidConfig(err.to_string()))?;

        match config.detect_backend()? {
            DbBackend::Sqlite => {
                #[cfg(feature = "sqlite")]
                {
                    let sq_cfg = config.to_sqlite_pool_config(clock);
                    let handle = SqliteHandle::open_url(config.url.expose_secret(), sq_cfg).await?;
                    Ok(Self {
                        inner: Arc::new(DbInner::Sqlite(handle)),
                    })
                }
                #[cfg(not(feature = "sqlite"))]
                {
                    let _ = clock;
                    Err(DbError::UnsupportedBackend(
                        "SQLite URL provided but `svrkit-db/sqlite` feature is not enabled",
                    ))
                }
            }
            DbBackend::Postgres => {
                #[cfg(feature = "postgres")]
                {
                    let pg_cfg = config.to_pg_pool_config(clock)?;
                    let handle =
                        PgHandle::connect(config.url.expose_secret(), pg_cfg, None).await?;
                    Ok(Self {
                        inner: Arc::new(DbInner::Postgres(Box::new(handle))),
                    })
                }
                #[cfg(not(feature = "postgres"))]
                {
                    let _ = clock;
                    Err(DbError::UnsupportedBackend(
                        "PostgreSQL URL provided but `svrkit-db/postgres` feature is not enabled",
                    ))
                }
            }
        }
    }

    /// Opens a fast deterministic `:memory:` SQLite database (`max_connections(1)`, keep-alive).
    #[cfg(feature = "sqlite")]
    pub async fn open_in_memory() -> Result<Self, DbError> {
        Self::open_in_memory_with_config(SqlitePoolConfig::default()).await
    }

    /// Opens a `:memory:` SQLite database with custom [`SqlitePoolConfig`].
    #[cfg(feature = "sqlite")]
    pub async fn open_in_memory_with_config(config: SqlitePoolConfig) -> Result<Self, DbError> {
        let handle = SqliteHandle::open_in_memory(config).await?;
        Ok(Self {
            inner: Arc::new(DbInner::Sqlite(handle)),
        })
    }

    /// Opens a file-backed WAL SQLite database (`1 IMMEDIATE` writer + `N query_only` readers).
    #[cfg(feature = "sqlite")]
    pub async fn open_sqlite_file(
        path: impl AsRef<Path>,
        config: SqlitePoolConfig,
    ) -> Result<Self, DbError> {
        let handle = SqliteHandle::open_file(path, config).await?;
        Ok(Self {
            inner: Arc::new(DbInner::Sqlite(handle)),
        })
    }

    /// Connects a hardened PostgreSQL [`Db`] pool.
    #[cfg(feature = "postgres")]
    pub async fn connect_postgres(
        database_url: &str,
        config: PgPoolConfig,
    ) -> Result<Self, DbError> {
        let handle = PgHandle::connect(database_url, config, None).await?;
        Ok(Self {
            inner: Arc::new(DbInner::Postgres(Box::new(handle))),
        })
    }

    /// Connects a hardened PostgreSQL [`Db`] pool and verifies the runtime role against
    /// `role_policy` on startup and readiness checks.
    #[cfg(feature = "postgres")]
    pub async fn connect_postgres_with_role_check(
        database_url: &str,
        config: PgPoolConfig,
        role_policy: RuntimeRolePolicy,
    ) -> Result<Self, DbError> {
        let handle = PgHandle::connect(database_url, config, Some(role_policy)).await?;
        Ok(Self {
            inner: Arc::new(DbInner::Postgres(Box::new(handle))),
        })
    }

    /// Wraps an already-configured [`sqlx::PgPool`] into a [`Db`] handle.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn from_pg_pool(
        pool: sqlx::PgPool,
        search_path: crate::config::PgSearchPath,
        clock: EpochClock,
    ) -> Self {
        Self {
            inner: Arc::new(DbInner::Postgres(Box::new(PgHandle::from_pool(
                pool,
                search_path,
                clock,
            )))),
        }
    }

    /// Returns the active [`DbBackend`] (`Sqlite` or `Postgres`).
    #[must_use]
    pub fn backend(&self) -> DbBackend {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(_) => DbBackend::Sqlite,
            #[cfg(feature = "postgres")]
            DbInner::Postgres(_) => DbBackend::Postgres,
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => DbBackend::Sqlite,
        }
    }

    /// Returns `true` when backed by an in-memory SQLite database.
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => h.is_in_memory(),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(_) => false,
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => false,
        }
    }

    /// Returns the pool's configured [`EpochClock`].
    #[must_use]
    pub fn clock(&self) -> &EpochClock {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => h.clock(),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => h.clock(),
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(c) => c,
        }
    }

    /// Captures SQLite writer wait-time statistics (returns default zeros on PostgreSQL).
    #[must_use]
    pub fn write_lock_wait_stats(&self) -> WriteLockWaitStats {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => h.write_lock_wait_stats(),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(_) => WriteLockWaitStats::default(),
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => WriteLockWaitStats::default(),
        }
    }

    /// Escape hatch returning the underlying SQLite writer pool when running on SQLite.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn as_sqlite_writer(&self) -> Option<&sqlx::SqlitePool> {
        match &*self.inner {
            DbInner::Sqlite(h) => Some(h.writer_pool()),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(_) => None,
        }
    }

    /// Escape hatch returning the underlying SQLite reader pool when running on SQLite.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn as_sqlite_readers(&self) -> Option<&sqlx::SqlitePool> {
        match &*self.inner {
            DbInner::Sqlite(h) => Some(h.reader_pool()),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(_) => None,
        }
    }

    /// Escape hatch returning the underlying PostgreSQL pool when running on PostgreSQL.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn as_postgres(&self) -> Option<&sqlx::PgPool> {
        match &*self.inner {
            DbInner::Postgres(h) => Some(h.pool()),
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(_) => None,
        }
    }

    /// Begins a read-write transaction (`BEGIN IMMEDIATE` on SQLite writer; `BEGIN` on PG).
    pub async fn begin(&self) -> Result<DbTx<'static>, DbError> {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => Ok(DbTx::from_sqlite(h.begin_write().await?)),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => Ok(DbTx::from_postgres(h.begin_write().await?)),
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => Err(DbError::UnsupportedBackend(
                "no database driver feature enabled in svrkit-db",
            )),
        }
    }

    /// Begins a read-only snapshot transaction (`PRAGMA query_only = ON` + `BEGIN DEFERRED` on
    /// SQLite reader; `BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY` on PostgreSQL).
    pub async fn begin_read(&self) -> Result<DbTx<'static>, DbError> {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => Ok(DbTx::from_sqlite(h.begin_read().await?)),
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => Ok(DbTx::from_postgres(h.begin_read().await?)),
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => Err(DbError::UnsupportedBackend(
                "no database driver feature enabled in svrkit-db",
            )),
        }
    }

    /// Begins a transaction honoring explicit [`TxIsolation`] and [`TxReplayability`].
    pub async fn begin_with(
        &self,
        isolation: TxIsolation,
        replayability: TxReplayability,
    ) -> Result<DbTx<'static>, DbError> {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => {
                let _ = isolation;
                if replayability.is_read_only() {
                    Ok(DbTx::from_sqlite(h.begin_read().await?))
                } else {
                    Ok(DbTx::from_sqlite(h.begin_write().await?))
                }
            }
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => Ok(DbTx::from_postgres(
                h.begin_with(isolation.begin_sql(replayability)).await?,
            )),
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => {
                let _ = (isolation, replayability);
                Err(DbError::UnsupportedBackend(
                    "no database driver feature enabled in svrkit-db",
                ))
            }
        }
    }

    /// Executes `work` inside a read-write transaction, committing on `Ok` and rolling back on
    /// `Err` or drop.
    pub async fn write_tx<T, E, F>(&self, work: F) -> Result<T, E>
    where
        E: From<DbError>,
        F: for<'tx> FnOnce(&'tx mut DbTx<'static>) -> BoxFuture<'tx, Result<T, E>>,
    {
        let mut tx = self.begin().await.map_err(E::from)?;
        let out = work(&mut tx).await?;
        tx.commit().await.map_err(E::from)?;
        Ok(out)
    }

    /// Executes `work` inside a read-only snapshot transaction.
    pub async fn read_tx<T, E, F>(&self, work: F) -> Result<T, E>
    where
        E: From<DbError>,
        F: for<'tx> FnOnce(&'tx mut DbTx<'static>) -> BoxFuture<'tx, Result<T, E>>,
    {
        let mut tx = self.begin_read().await.map_err(E::from)?;
        work(&mut tx).await
    }

    /// Executes an idempotent write transaction combining SHA-256 payload digesting, optional
    /// idempotency evaluation/persistence via [`DbIdempotencyStore`], and atomic commit.
    pub async fn idempotent_tx<Cmd, T, E, F>(
        &self,
        scope: &IdempotencyScope,
        resource_kind: &str,
        idempotency_key: Option<&IdempotencyKey>,
        command: &Cmd,
        work: F,
    ) -> Result<IdempotentExecution<IdempotencyReceipt<T>>, E>
    where
        Cmd: Serialize,
        T: Serialize + DeserializeOwned + Send,
        E: From<DbError>,
        F: for<'tx> FnOnce(
            &'tx mut DbTx<'static>,
        ) -> BoxFuture<'tx, Result<IdempotencyReceipt<T>, E>>,
    {
        let digest = compute_payload_sha256_bytes(command)
            .map_err(DbError::ReceiptSerialization)
            .map_err(E::from)?;
        let now = self.clock().now_ms();
        let store = DbIdempotencyStore::new();
        let mut tx = self.begin().await.map_err(E::from)?;
        let exec = store
            .execute_optional(
                &mut tx,
                scope,
                resource_kind,
                idempotency_key,
                &digest,
                now,
                work,
            )
            .await?;
        tx.commit().await.map_err(E::from)?;
        Ok(exec)
    }

    /// Applies strictly ordered, SHA-256-verified schema migrations atomically.
    pub async fn migrate(&self, migrations: &[Migration]) -> Result<MigrationReport, DbError> {
        let now_ms = self.clock().now_ms().as_millis();
        let mut tx = self.begin().await?;
        let report = apply_migrations_in_tx(&mut tx, migrations, now_ms).await?;
        tx.commit().await?;
        Ok(report)
    }

    /// Loads all rows from `_schema_migrations` ordered by ascending version.
    pub async fn applied_migrations(&self) -> Result<Vec<AppliedMigration>, DbError> {
        let mut tx = self.begin_read().await?;
        load_applied_migrations(&mut tx).await
    }

    /// Executes a lightweight backend-appropriate readiness check.
    pub async fn check_ready(&self) -> Result<(), DbError> {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => h.check_ready().await,
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => h.check_ready().await,
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => Err(DbError::UnsupportedBackend(
                "no database driver feature enabled in svrkit-db",
            )),
        }
    }

    /// Registers a critical readiness probe for this [`Db`] on `registry`.
    pub fn register_readiness_probe(
        &self,
        registry: &ReadinessRegistry,
        name: impl Into<String>,
        timeout: Duration,
    ) -> Result<(), ReadinessRegistrationError> {
        let db = self.clone();
        registry.register_critical(name, timeout, move || {
            let db = db.clone();
            async move { db.check_ready().await }
        })
    }

    /// Gracefully closes underlying connection pools.
    pub async fn close(&self) {
        match &*self.inner {
            #[cfg(feature = "sqlite")]
            DbInner::Sqlite(h) => h.close().await,
            #[cfg(feature = "postgres")]
            DbInner::Postgres(h) => h.close().await,
            #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
            DbInner::Unconfigured(_) => {}
        }
    }
}

/// Active database transaction shared across application tables and multiple mechanisms
/// (`DbIdempotencyStore`, `DbOutboxStore`, `SqlIamStore`, `SqlLedgerStore`, `SqlPaymentStore`,
/// `SqlWorkflowStore`) for single-transaction atomic commits.
pub struct DbTx<'c> {
    #[cfg(feature = "sqlite")]
    sqlite: Option<sqlx::Transaction<'c, sqlx::Sqlite>>,
    #[cfg(feature = "postgres")]
    postgres: Option<sqlx::Transaction<'c, sqlx::Postgres>>,
    #[cfg(not(any(feature = "sqlite", feature = "postgres")))]
    _marker: std::marker::PhantomData<&'c ()>,
}

impl<'c> DbTx<'c> {
    #[cfg(feature = "sqlite")]
    pub(crate) fn from_sqlite(tx: sqlx::Transaction<'c, sqlx::Sqlite>) -> Self {
        Self {
            sqlite: Some(tx),
            #[cfg(feature = "postgres")]
            postgres: None,
        }
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn from_postgres(tx: sqlx::Transaction<'c, sqlx::Postgres>) -> Self {
        Self {
            #[cfg(feature = "sqlite")]
            sqlite: None,
            postgres: Some(tx),
        }
    }

    /// Returns the active [`DbBackend`] for this transaction.
    #[must_use]
    pub fn backend(&self) -> DbBackend {
        #[cfg(feature = "sqlite")]
        if self.sqlite.is_some() {
            return DbBackend::Sqlite;
        }
        #[cfg(feature = "postgres")]
        if self.postgres.is_some() {
            return DbBackend::Postgres;
        }
        DbBackend::Sqlite
    }

    /// Escape hatch borrowing the underlying SQLite `sqlx::Transaction`.
    #[cfg(feature = "sqlite")]
    #[must_use]
    pub fn as_sqlite(&mut self) -> Option<&mut sqlx::Transaction<'c, sqlx::Sqlite>> {
        self.sqlite.as_mut()
    }

    /// Escape hatch borrowing the underlying PostgreSQL `sqlx::Transaction`.
    #[cfg(feature = "postgres")]
    #[must_use]
    pub fn as_postgres(&mut self) -> Option<&mut sqlx::Transaction<'c, sqlx::Postgres>> {
        self.postgres.as_mut()
    }

    /// Commits the transaction, escalating ambiguous commit errors to
    /// [`DbError::UnknownCommitOutcome`].
    pub async fn commit(self) -> Result<(), DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite {
            return tx.commit().await.map_err(DbError::from_commit_error);
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres {
            return tx.commit().await.map_err(DbError::from_commit_error);
        }
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Explicitly rolls back the transaction (dropping [`DbTx`] also rolls back automatically).
    pub async fn rollback(self) -> Result<(), DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite {
            return tx.rollback().await.map_err(DbError::Database);
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres {
            return tx.rollback().await.map_err(DbError::Database);
        }
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Executes a multi-statement DDL/SQL batch inside this transaction.
    pub async fn execute_batch(&mut self, sql: &str) -> Result<(), DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite.as_mut() {
            sqlx::raw_sql(sql).execute(&mut **tx).await?;
            return Ok(());
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres.as_mut() {
            sqlx::raw_sql(sql).execute(&mut **tx).await?;
            return Ok(());
        }
        let _ = sql;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Executes a parameterized DML [`DbQuery`] inside this transaction.
    pub async fn execute(&mut self, q: DbQuery<'_>) -> Result<DbExecResult, DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite.as_mut() {
            let res = crate::types::bind_sqlite_query(q.sql(), q.params())
                .execute(&mut **tx)
                .await?;
            return Ok(DbExecResult {
                rows_affected: res.rows_affected(),
            });
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres.as_mut() {
            let res = crate::types::bind_postgres_query(q.sql(), q.params())
                .execute(&mut **tx)
                .await?;
            return Ok(DbExecResult {
                rows_affected: res.rows_affected(),
            });
        }
        let _ = q;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Executes a parameterized [`DbQuery`] and returns exactly one [`DbRow`].
    pub async fn fetch_one(&mut self, q: DbQuery<'_>) -> Result<DbRow, DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite.as_mut() {
            let row = crate::types::bind_sqlite_query(q.sql(), q.params())
                .fetch_one(&mut **tx)
                .await?;
            return Ok(DbRow::from_sqlite(row));
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres.as_mut() {
            let row = crate::types::bind_postgres_query(q.sql(), q.params())
                .fetch_one(&mut **tx)
                .await?;
            return Ok(DbRow::from_postgres(row));
        }
        let _ = q;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Executes a parameterized [`DbQuery`] and returns at most one [`DbRow`].
    pub async fn fetch_optional(&mut self, q: DbQuery<'_>) -> Result<Option<DbRow>, DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite.as_mut() {
            let row = crate::types::bind_sqlite_query(q.sql(), q.params())
                .fetch_optional(&mut **tx)
                .await?;
            return Ok(row.map(DbRow::from_sqlite));
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres.as_mut() {
            let row = crate::types::bind_postgres_query(q.sql(), q.params())
                .fetch_optional(&mut **tx)
                .await?;
            return Ok(row.map(DbRow::from_postgres));
        }
        let _ = q;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Executes a parameterized [`DbQuery`] and returns all matching [`DbRow`]s.
    pub async fn fetch_all(&mut self, q: DbQuery<'_>) -> Result<Vec<DbRow>, DbError> {
        #[cfg(feature = "sqlite")]
        if let Some(tx) = self.sqlite.as_mut() {
            let rows = crate::types::bind_sqlite_query(q.sql(), q.params())
                .fetch_all(&mut **tx)
                .await?;
            return Ok(rows.into_iter().map(DbRow::from_sqlite).collect());
        }
        #[cfg(feature = "postgres")]
        if let Some(tx) = self.postgres.as_mut() {
            let rows = crate::types::bind_postgres_query(q.sql(), q.params())
                .fetch_all(&mut **tx)
                .await?;
            return Ok(rows.into_iter().map(DbRow::from_postgres).collect());
        }
        let _ = q;
        Err(DbError::UnsupportedBackend(
            "no database driver feature enabled in svrkit-db",
        ))
    }

    /// Convenience alias for `q.fetch_one_as(self)`.
    pub async fn fetch_one_as<T: FromDbRow>(&mut self, q: DbQuery<'_>) -> Result<T, DbError> {
        q.fetch_one_as(self).await
    }

    /// Convenience alias for `q.fetch_optional_as(self)`.
    pub async fn fetch_optional_as<T: FromDbRow>(
        &mut self,
        q: DbQuery<'_>,
    ) -> Result<Option<T>, DbError> {
        q.fetch_optional_as(self).await
    }

    /// Convenience alias for `q.fetch_all_as(self)`.
    pub async fn fetch_all_as<T: FromDbRow>(&mut self, q: DbQuery<'_>) -> Result<Vec<T>, DbError> {
        q.fetch_all_as(self).await
    }

    /// Convenience alias for `q.fetch_scalar(self)`.
    pub async fn fetch_scalar<T: FromDbColumn>(&mut self, q: DbQuery<'_>) -> Result<T, DbError> {
        q.fetch_scalar(self).await
    }

    /// Convenience alias for `q.fetch_optional_scalar(self)`.
    pub async fn fetch_optional_scalar<T: FromDbColumn>(
        &mut self,
        q: DbQuery<'_>,
    ) -> Result<Option<T>, DbError> {
        q.fetch_optional_scalar(self).await
    }
}

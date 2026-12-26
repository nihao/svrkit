//! SQLite connection pool:
//! - File mode: 1 dedicated `IMMEDIATE` write connection + `N` round-robin WAL read-only
//!   connections (`PRAGMA query_only = ON`).
//! - `:memory:` mode: 1 shared connection with scoped `PRAGMA query_only = ON` guards for reads.
//! - Microsecond [`WriteLockWaitStats`] tracking on write-lock acquisitions.
//! - Clean synchronous transaction closures plus on-demand `tokio::task::spawn_blocking` offload
//!   that never blocks the async executor and propagates `tracing` spans/dispatchers.
//! - Direct [`ReadinessRegistry`] integration for composition roots.

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior};
use svrkit_runtime::{EpochClock, ReadinessRegistrationError, ReadinessRegistry};

use crate::error::SqliteError;
use crate::migrations::{apply_migrations_in_tx, load_applied_migrations};
use crate::pure::{Migration, MigrationReport, SqliteAppliedMigration};

/// Default number of WAL read-only connections in file mode.
pub const DEFAULT_READ_POOL_SIZE: usize = 4;

/// Default SQLite `PRAGMA busy_timeout` duration (`5s`).
pub const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// SQLite `PRAGMA synchronous` durability mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SynchronousMode {
    /// `PRAGMA synchronous = NORMAL;` — standard safe and fast WAL default.
    #[default]
    Normal,
    /// `PRAGMA synchronous = FULL;` — maximum durability with extra fsync overhead.
    Full,
}

impl SynchronousMode {
    const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Normal => "PRAGMA synchronous = NORMAL;",
            Self::Full => "PRAGMA synchronous = FULL;",
        }
    }
}

/// Configuration for [`SqlitePool`].
#[derive(Debug, Clone)]
pub struct SqlitePoolConfig {
    /// Number of read-only WAL reader connections in file mode (must be `>= 1`).
    pub read_pool_size: usize,
    /// `PRAGMA busy_timeout` duration applied to every connection.
    pub busy_timeout: Duration,
    /// `PRAGMA synchronous` durability mode applied to the writer connection.
    pub synchronous: SynchronousMode,
    /// Enforces `PRAGMA foreign_keys = ON` on every connection when `true`.
    pub foreign_keys: bool,
    /// Optional `PRAGMA wal_autocheckpoint` page threshold applied to the writer connection.
    pub wal_autocheckpoint: Option<u32>,
    /// Clock used for migration (`applied_at_ms`) and caller timestamps.
    pub clock: EpochClock,
}

/// Deprecated alias for [`SqlitePoolConfig`].
#[deprecated(since = "0.4.0", note = "use `SqlitePoolConfig` instead")]
pub type SqliteConfig = SqlitePoolConfig;

impl Default for SqlitePoolConfig {
    fn default() -> Self {
        Self {
            read_pool_size: DEFAULT_READ_POOL_SIZE,
            busy_timeout: DEFAULT_BUSY_TIMEOUT,
            synchronous: SynchronousMode::Normal,
            foreign_keys: true,
            wal_autocheckpoint: None,
            clock: EpochClock::system(),
        }
    }
}

impl SqlitePoolConfig {
    /// Creates a [`SqlitePoolConfig`] with default settings.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the number of round-robin WAL read connections in file mode.
    #[must_use]
    pub const fn with_read_pool_size(mut self, read_pool_size: usize) -> Self {
        self.read_pool_size = read_pool_size;
        self
    }

    /// Sets the SQLite `busy_timeout` duration.
    #[must_use]
    pub const fn with_busy_timeout(mut self, busy_timeout: Duration) -> Self {
        self.busy_timeout = busy_timeout;
        self
    }

    /// Sets `PRAGMA synchronous`.
    #[must_use]
    pub const fn with_synchronous(mut self, synchronous: SynchronousMode) -> Self {
        self.synchronous = synchronous;
        self
    }

    /// Enables or disables `PRAGMA foreign_keys`.
    #[must_use]
    pub const fn with_foreign_keys(mut self, foreign_keys: bool) -> Self {
        self.foreign_keys = foreign_keys;
        self
    }

    /// Sets `PRAGMA wal_autocheckpoint` in pages.
    #[must_use]
    pub const fn with_wal_autocheckpoint(mut self, pages: u32) -> Self {
        self.wal_autocheckpoint = Some(pages);
        self
    }

    /// Sets the [`EpochClock`] used by the pool (e.g. fixed clock in deterministic tests).
    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    fn validate(&self, file_mode: bool) -> Result<u64, SqliteError> {
        if file_mode && self.read_pool_size == 0 {
            return Err(SqliteError::InvalidConfig(
                "read_pool_size must be at least 1 in file mode".to_owned(),
            ));
        }
        let busy_ms = u64::try_from(self.busy_timeout.as_millis()).map_err(|_| {
            SqliteError::InvalidConfig("busy_timeout exceeds supported range".to_owned())
        })?;
        Ok(busy_ms)
    }
}

/// Lock-free microsecond wait-time statistics for acquiring the dedicated writer mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteLockWaitStats {
    pub acquisitions: u64,
    pub total_wait_micros: u64,
    pub max_wait_micros: u64,
    pub last_wait_micros: u64,
}

impl WriteLockWaitStats {
    /// Returns the mean wait duration in microseconds (`0` when `acquisitions == 0`).
    #[must_use]
    pub const fn avg_wait_micros(&self) -> u64 {
        match self.total_wait_micros.checked_div(self.acquisitions) {
            Some(avg) => avg,
            None => 0,
        }
    }
}

#[derive(Default)]
struct AtomicWriteLockWaitStats {
    acquisitions: AtomicU64,
    total_wait_micros: AtomicU64,
    max_wait_micros: AtomicU64,
    last_wait_micros: AtomicU64,
}

impl AtomicWriteLockWaitStats {
    fn record(&self, wait_micros: u64) {
        self.acquisitions.fetch_add(1, Ordering::AcqRel);
        self.total_wait_micros
            .fetch_add(wait_micros, Ordering::Relaxed);
        self.max_wait_micros
            .fetch_max(wait_micros, Ordering::Relaxed);
        self.last_wait_micros.store(wait_micros, Ordering::Relaxed);
    }

    fn snapshot(&self) -> WriteLockWaitStats {
        WriteLockWaitStats {
            acquisitions: self.acquisitions.load(Ordering::Acquire),
            total_wait_micros: self.total_wait_micros.load(Ordering::Relaxed),
            max_wait_micros: self.max_wait_micros.load(Ordering::Relaxed),
            last_wait_micros: self.last_wait_micros.load(Ordering::Relaxed),
        }
    }
}

enum PoolBackend {
    File {
        writer: Mutex<Connection>,
        readers: Vec<Mutex<Connection>>,
        next_reader: AtomicUsize,
    },
    InMemory {
        conn: Mutex<Connection>,
    },
}

struct SqlitePoolInner {
    backend: PoolBackend,
    write_stats: AtomicWriteLockWaitStats,
    clock: EpochClock,
}

/// Cloneable SQLite connection pool supporting WAL file mode (`1` writer + `N` read-only readers)
/// and `:memory:` single-connection test mode.
#[derive(Clone)]
pub struct SqlitePool {
    inner: Arc<SqlitePoolInner>,
}

impl fmt::Debug for SqlitePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlitePool")
            .field("in_memory", &self.is_in_memory())
            .field("reader_count", &self.reader_count())
            .field("write_lock_wait_stats", &self.write_lock_wait_stats())
            .finish()
    }
}

impl SqlitePool {
    /// Opens a file-backed WAL SQLite pool using [`SqlitePoolConfig::default`].
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, SqliteError> {
        Self::open_file_with_config(path, SqlitePoolConfig::default())
    }

    /// Opens a file-backed WAL SQLite pool with `1` dedicated `IMMEDIATE` writer and
    /// `config.read_pool_size` round-robin read-only (`PRAGMA query_only = ON`) readers.
    pub fn open_file_with_config(
        path: impl AsRef<Path>,
        config: SqlitePoolConfig,
    ) -> Result<Self, SqliteError> {
        let busy_ms = config.validate(true)?;
        let path = path.as_ref();

        let writer = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure_writer_connection(&writer, &config, busy_ms, true)?;

        let mut readers = Vec::with_capacity(config.read_pool_size);
        for _ in 0..config.read_pool_size {
            // Open with READ_WRITE so SQLite can map/create the WAL `-shm` index even on an
            // empty brand-new file, then enforce engine-level read-only via `PRAGMA query_only = ON`.
            let reader = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure_reader_connection(&reader, &config, busy_ms)?;
            readers.push(Mutex::new(reader));
        }

        Ok(Self {
            inner: Arc::new(SqlitePoolInner {
                backend: PoolBackend::File {
                    writer: Mutex::new(writer),
                    readers,
                    next_reader: AtomicUsize::new(0),
                },
                write_stats: AtomicWriteLockWaitStats::default(),
                clock: config.clock,
            }),
        })
    }

    /// Opens a `:memory:` single-connection SQLite pool using [`SqlitePoolConfig::default`].
    pub fn open_in_memory() -> Result<Self, SqliteError> {
        Self::open_in_memory_with_config(SqlitePoolConfig::default())
    }

    /// Opens a `:memory:` single-connection SQLite pool with custom [`SqlitePoolConfig`].
    pub fn open_in_memory_with_config(config: SqlitePoolConfig) -> Result<Self, SqliteError> {
        let busy_ms = config.validate(false)?;
        let conn = Connection::open_in_memory_with_flags(
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        configure_writer_connection(&conn, &config, busy_ms, false)?;

        Ok(Self {
            inner: Arc::new(SqlitePoolInner {
                backend: PoolBackend::InMemory {
                    conn: Mutex::new(conn),
                },
                write_stats: AtomicWriteLockWaitStats::default(),
                clock: config.clock,
            }),
        })
    }

    /// Returns `true` if this pool is backed by a single `:memory:` connection.
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        matches!(self.inner.backend, PoolBackend::InMemory { .. })
    }

    /// Returns the number of reader slots (`read_pool_size` in file mode, `1` in `:memory:` mode).
    #[must_use]
    pub fn reader_count(&self) -> usize {
        match &self.inner.backend {
            PoolBackend::File { readers, .. } => readers.len(),
            PoolBackend::InMemory { .. } => 1,
        }
    }

    /// Returns the pool's configured [`EpochClock`].
    #[must_use]
    pub fn clock(&self) -> &EpochClock {
        &self.inner.clock
    }

    /// Captures a lock-free snapshot of writer mutex acquisition wait statistics in microseconds.
    #[must_use]
    pub fn write_lock_wait_stats(&self) -> WriteLockWaitStats {
        self.inner.write_stats.snapshot()
    }

    /// Executes a synchronous read-only closure on a pooled reader connection.
    ///
    /// Both file mode (`PRAGMA query_only = ON`) and `:memory:` mode (scoped `query_only = ON`
    /// guard) reject accidental write statements with `SQLITE_READONLY`.
    pub fn read<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Connection) -> Result<T, E>,
        E: From<SqliteError>,
    {
        match &self.inner.backend {
            PoolBackend::File {
                readers,
                next_reader,
                ..
            } => {
                let conn = acquire_reader_round_robin(readers, next_reader).map_err(E::from)?;
                recover_clean_autocommit(&conn);
                work(&conn)
            }
            PoolBackend::InMemory { conn } => {
                let mut guard = lock_unpoisoned(conn);
                recover_clean_autocommit(&guard);
                let ro = InMemoryQueryOnlyGuard::enter(&mut guard).map_err(E::from)?;
                work(ro.conn)
            }
        }
    }

    /// Executes a synchronous read-only `DEFERRED` transaction on a pooled reader connection,
    /// pinning a consistent WAL snapshot across multiple `SELECT` statements.
    pub fn read_tx<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, E>,
        E: From<SqliteError>,
    {
        match &self.inner.backend {
            PoolBackend::File {
                readers,
                next_reader,
                ..
            } => {
                let mut conn = acquire_reader_round_robin(readers, next_reader).map_err(E::from)?;
                recover_clean_autocommit(&conn);
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(SqliteError::from)
                    .map_err(E::from)?;
                let out = work(&tx);
                drop(tx);
                out
            }
            PoolBackend::InMemory { conn } => {
                let mut guard = lock_unpoisoned(conn);
                recover_clean_autocommit(&guard);
                let ro = InMemoryQueryOnlyGuard::enter(&mut guard).map_err(E::from)?;
                let tx = ro
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(SqliteError::from)
                    .map_err(E::from)?;
                let out = work(&tx);
                drop(tx);
                out
            }
        }
    }

    /// Executes a synchronous `IMMEDIATE` write transaction on the dedicated writer connection.
    ///
    /// - Measures writer mutex acquisition wait time in microseconds into [`WriteLockWaitStats`].
    /// - Commits when `work` returns `Ok`; automatically rolls back when `work` returns `Err` or panics.
    pub fn write_tx<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, E>,
        E: From<SqliteError>,
    {
        let mut conn = self.lock_writer();
        recover_clean_autocommit(&conn);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(SqliteError::from)
            .map_err(E::from)?;

        let value = work(&tx)?;
        tx.commit()
            .map_err(SqliteError::from_commit_error)
            .map_err(E::from)?;
        Ok(value)
    }

    /// Runs strictly ordered, SHA-256-verified migrations inside a single `IMMEDIATE` transaction.
    ///
    /// Returns [`SqliteError::DataIntegrityError`] if historical `_schema_migrations` entries were
    /// tampered with, deleted, duplicated, or diverge from `migrations`.
    pub fn migrate(&self, migrations: &[Migration]) -> Result<MigrationReport, SqliteError> {
        let now_ms = self.inner.clock.now_millis();
        self.write_tx(|tx| apply_migrations_in_tx(tx, migrations, now_ms))
    }

    /// Returns all applied `_schema_migrations` rows ordered by ascending version.
    pub fn applied_migrations(&self) -> Result<Vec<SqliteAppliedMigration>, SqliteError> {
        self.read(load_applied_migrations)
    }

    /// Synchronous lightweight readiness probe (`SELECT 1`) using a reader connection without
    /// acquiring the writer mutex in file mode.
    pub fn check_ready(&self) -> Result<(), SqliteError> {
        let val: i64 = self.read(|conn| {
            conn.query_row("SELECT 1", [], |row| row.get(0))
                .map_err(SqliteError::from)
        })?;
        if val == 1 {
            Ok(())
        } else {
            Err(SqliteError::InvalidConfig(format!(
                "unexpected sqlite readiness probe result: {val}"
            )))
        }
    }

    /// Offloads [`Self::read`] onto Tokio's blocking thread pool without blocking the async executor,
    /// propagating the caller's current `tracing::Dispatch` and `tracing::Span`.
    pub async fn read_async<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Connection) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<SqliteError> + Send + 'static,
    {
        let pool = self.clone();
        run_blocking(move || pool.read(work)).await
    }

    /// Offloads [`Self::read_tx`] onto Tokio's blocking thread pool without blocking the async
    /// executor, propagating the caller's current `tracing::Dispatch` and `tracing::Span`.
    pub async fn read_tx_async<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<SqliteError> + Send + 'static,
    {
        let pool = self.clone();
        run_blocking(move || pool.read_tx(work)).await
    }

    /// Offloads [`Self::write_tx`] onto Tokio's blocking thread pool without blocking the async
    /// executor, propagating the caller's current `tracing::Dispatch` and `tracing::Span`.
    pub async fn write_tx_async<T, E, F>(&self, work: F) -> Result<T, E>
    where
        F: FnOnce(&Transaction<'_>) -> Result<T, E> + Send + 'static,
        T: Send + 'static,
        E: From<SqliteError> + Send + 'static,
    {
        let pool = self.clone();
        run_blocking(move || pool.write_tx(work)).await
    }

    /// Offloads [`Self::migrate`] onto Tokio's blocking thread pool without blocking the async
    /// executor.
    pub async fn migrate_async(
        &self,
        migrations: &'static [Migration],
    ) -> Result<MigrationReport, SqliteError> {
        let pool = self.clone();
        run_blocking(move || pool.migrate(migrations)).await
    }

    /// Async readiness probe offloading [`Self::check_ready`] onto Tokio's blocking thread pool.
    pub async fn check_ready_async(&self) -> Result<(), SqliteError> {
        let pool = self.clone();
        run_blocking(move || pool.check_ready()).await
    }

    /// Registers a critical readiness probe on `registry` backed by [`Self::check_ready_async`].
    ///
    /// Intended to be invoked from the application composition root.
    pub fn register_readiness_probe(
        &self,
        registry: &ReadinessRegistry,
        name: impl Into<String>,
        timeout: Duration,
    ) -> Result<(), ReadinessRegistrationError> {
        let pool = self.clone();
        registry.register_critical(name, timeout, move || {
            let pool = pool.clone();
            async move { pool.check_ready_async().await }
        })
    }

    fn lock_writer(&self) -> MutexGuard<'_, Connection> {
        let mutex = match &self.inner.backend {
            PoolBackend::File { writer, .. } => writer,
            PoolBackend::InMemory { conn } => conn,
        };
        let started = Instant::now();
        let guard = lock_unpoisoned(mutex);
        let wait_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.inner.write_stats.record(wait_micros);
        guard
    }
}

fn configure_writer_connection(
    conn: &Connection,
    config: &SqlitePoolConfig,
    busy_ms: u64,
    require_wal: bool,
) -> Result<(), SqliteError> {
    conn.execute_batch(&format!("PRAGMA busy_timeout = {busy_ms};"))?;

    if require_wal {
        let actual_mode: String =
            conn.query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))?;
        if !actual_mode.eq_ignore_ascii_case("wal") {
            return Err(SqliteError::WalModeUnavailable {
                actual: actual_mode,
            });
        }
        conn.execute_batch(config.synchronous.pragma_sql())?;
        if let Some(pages) = config.wal_autocheckpoint {
            conn.execute_batch(&format!("PRAGMA wal_autocheckpoint = {pages};"))?;
        }
    }

    let fk_value = if config.foreign_keys { "ON" } else { "OFF" };
    conn.execute_batch(&format!(
        "PRAGMA foreign_keys = {fk_value}; PRAGMA temp_store = MEMORY;"
    ))?;

    Ok(())
}

fn configure_reader_connection(
    conn: &Connection,
    config: &SqlitePoolConfig,
    busy_ms: u64,
) -> Result<(), SqliteError> {
    let fk_value = if config.foreign_keys { "ON" } else { "OFF" };
    conn.execute_batch(&format!(
        "PRAGMA busy_timeout = {busy_ms}; \
         PRAGMA foreign_keys = {fk_value}; \
         PRAGMA temp_store = MEMORY; \
         PRAGMA query_only = ON;"
    ))?;

    let query_only: i64 = conn.query_row("PRAGMA query_only;", [], |row| row.get(0))?;
    if query_only != 1 {
        return Err(SqliteError::InvalidConfig(format!(
            "failed to enable PRAGMA query_only on reader connection (got {query_only})"
        )));
    }
    Ok(())
}

fn acquire_reader_round_robin<'a>(
    readers: &'a [Mutex<Connection>],
    next_reader: &AtomicUsize,
) -> Result<MutexGuard<'a, Connection>, SqliteError> {
    let len = readers.len();
    if len == 0 {
        return Err(SqliteError::InvalidConfig(
            "reader connection pool is empty".to_owned(),
        ));
    }
    let start = next_reader.fetch_add(1, Ordering::Relaxed) % len;
    for offset in 0..len {
        let idx = (start + offset) % len;
        if let Some(reader) = readers.get(idx) {
            match reader.try_lock() {
                Ok(guard) => return Ok(guard),
                Err(TryLockError::Poisoned(poisoned)) => return Ok(poisoned.into_inner()),
                Err(TryLockError::WouldBlock) => {}
            }
        }
    }
    let fallback = readers
        .get(start)
        .or_else(|| readers.first())
        .ok_or_else(|| SqliteError::InvalidConfig("reader connection pool is empty".to_owned()))?;
    Ok(lock_unpoisoned(fallback))
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn recover_clean_autocommit(conn: &Connection) {
    if !conn.is_autocommit() {
        let _ = conn.execute_batch("ROLLBACK;");
    }
}

struct InMemoryQueryOnlyGuard<'a> {
    conn: &'a mut Connection,
}

impl<'a> InMemoryQueryOnlyGuard<'a> {
    fn enter(conn: &'a mut Connection) -> Result<Self, SqliteError> {
        conn.execute_batch("PRAGMA query_only = ON;")?;
        Ok(Self { conn })
    }
}

impl Drop for InMemoryQueryOnlyGuard<'_> {
    fn drop(&mut self) {
        recover_clean_autocommit(self.conn);
        let _ = self.conn.execute_batch("PRAGMA query_only = OFF;");
    }
}

async fn run_blocking<T, E, F>(work: F) -> Result<T, E>
where
    F: FnOnce() -> Result<T, E> + Send + 'static,
    T: Send + 'static,
    E: From<SqliteError> + Send + 'static,
{
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    let handle = tokio::task::spawn_blocking(move || {
        tracing::dispatcher::with_default(&dispatch, || {
            let _entered = span.enter();
            work()
        })
    });
    match handle.await {
        Ok(res) => res,
        Err(join_err) => Err(SqliteError::BlockingTaskFailed(join_err.to_string()).into()),
    }
}

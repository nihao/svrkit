//! `sqlx` 0.8 SQLite backend implementing:
//! - File mode: `1` dedicated `BEGIN IMMEDIATE` WAL writer pool + `N` `PRAGMA query_only = ON`
//!   read-only WAL reader connections, with microsecond [`WriteLockWaitStats`].
//! - `:memory:` mode: `1` keep-alive connection (`idle_timeout(None)`, `max_lifetime(None)`) with
//!   `after_release` `PRAGMA query_only = OFF` reset guaranteeing cancellation safety if a read
//!   future is dropped mid-`.await`.

use std::path::Path;
use std::str::FromStr as _;
use std::time::Instant;

use sqlx::Executor as _;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use svrkit_runtime::EpochClock;

use crate::backend::{AtomicWriteLockWaitStats, WriteLockWaitStats};
use crate::config::SqlitePoolConfig;
use crate::error::DbError;

pub(crate) enum SqliteBackendMode {
    File {
        writer: SqlitePool,
        readers: SqlitePool,
    },
    InMemory {
        conn: SqlitePool,
    },
}

pub(crate) struct SqliteHandle {
    mode: SqliteBackendMode,
    write_stats: AtomicWriteLockWaitStats,
    clock: EpochClock,
}

impl SqliteHandle {
    pub(crate) async fn open_in_memory(config: SqlitePoolConfig) -> Result<Self, DbError> {
        let busy_ms = config.validate(false)?;
        let fk_value = if config.foreign_keys { "ON" } else { "OFF" };
        let init_sql = format!(
            "PRAGMA busy_timeout = {busy_ms}; \
             PRAGMA foreign_keys = {fk_value}; \
             PRAGMA temp_store = MEMORY;"
        );

        let connect_opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .map_err(|err| DbError::InvalidConfig(format!("sqlite::memory: options: {err}")))?
            .create_if_missing(true);

        let conn = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .after_connect(move |conn, _meta| {
                let sql = init_sql.clone();
                Box::pin(async move {
                    conn.execute(sql.as_str()).await?;
                    Ok(())
                })
            })
            .after_release(|conn, _meta| {
                Box::pin(async move {
                    conn.execute("PRAGMA query_only = OFF;").await?;
                    Ok(true)
                })
            })
            .connect_with(connect_opts)
            .await?;

        Ok(Self {
            mode: SqliteBackendMode::InMemory { conn },
            write_stats: AtomicWriteLockWaitStats::default(),
            clock: config.clock,
        })
    }

    pub(crate) async fn open_file(
        path: impl AsRef<Path>,
        config: SqlitePoolConfig,
    ) -> Result<Self, DbError> {
        let busy_ms = config.validate(true)?;
        let path = path.as_ref();
        let fk_value = if config.foreign_keys { "ON" } else { "OFF" };
        let sync_sql = config.synchronous.pragma_sql();
        let autockpt = config.wal_autocheckpoint;

        let writer_opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);

        let writer = SqlitePoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    let busy_sql = format!("PRAGMA busy_timeout = {busy_ms};");
                    conn.execute(busy_sql.as_str()).await?;
                    let mode: String = sqlx::query_scalar("PRAGMA journal_mode = WAL;")
                        .fetch_one(&mut *conn)
                        .await?;
                    if !mode.eq_ignore_ascii_case("wal") {
                        return Err(sqlx::Error::Configuration(
                            format!("SQLite WAL mode unavailable (got `{mode}`)").into(),
                        ));
                    }
                    conn.execute(sync_sql).await?;
                    if let Some(pages) = autockpt {
                        let ckpt = format!("PRAGMA wal_autocheckpoint = {pages};");
                        conn.execute(ckpt.as_str()).await?;
                    }
                    let tail =
                        format!("PRAGMA foreign_keys = {fk_value}; PRAGMA temp_store = MEMORY;");
                    conn.execute(tail.as_str()).await?;
                    Ok(())
                })
            })
            .connect_with(writer_opts)
            .await
            .map_err(map_wal_open_error)?;

        // Open readers with create_if_missing(false) and READ_WRITE (so SQLite can mmap WAL -shm),
        // then enforce engine-level read-only via `PRAGMA query_only = ON`.
        let reader_opts = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(false);
        let reader_count = u32::try_from(config.read_pool_size).unwrap_or(u32::MAX);
        let reader_init = format!(
            "PRAGMA busy_timeout = {busy_ms}; \
             PRAGMA foreign_keys = {fk_value}; \
             PRAGMA temp_store = MEMORY; \
             PRAGMA query_only = ON;"
        );

        let readers = SqlitePoolOptions::new()
            .max_connections(reader_count)
            .after_connect(move |conn, _meta| {
                let sql = reader_init.clone();
                Box::pin(async move {
                    conn.execute(sql.as_str()).await?;
                    let query_only: i64 = sqlx::query_scalar("PRAGMA query_only;")
                        .fetch_one(&mut *conn)
                        .await?;
                    if query_only != 1 {
                        return Err(sqlx::Error::Configuration(
                            format!("failed to enable PRAGMA query_only (got {query_only})").into(),
                        ));
                    }
                    Ok(())
                })
            })
            .connect_with(reader_opts)
            .await?;

        Ok(Self {
            mode: SqliteBackendMode::File { writer, readers },
            write_stats: AtomicWriteLockWaitStats::default(),
            clock: config.clock,
        })
    }

    pub(crate) async fn open_url(url: &str, config: SqlitePoolConfig) -> Result<Self, DbError> {
        let trimmed = url.trim();
        if trimmed == ":memory:"
            || trimmed == "sqlite::memory:"
            || trimmed.starts_with("sqlite::memory:?")
        {
            return Self::open_in_memory(config).await;
        }
        let path_part = trimmed
            .strip_prefix("sqlite://")
            .or_else(|| trimmed.strip_prefix("sqlite:"))
            .ok_or_else(|| DbError::InvalidConfig("invalid SQLite URL".to_owned()))?;
        let path_only = path_part.split('?').next().unwrap_or(path_part);
        if path_only.is_empty() || path_only == ":memory:" {
            return Self::open_in_memory(config).await;
        }
        Self::open_file(path_only, config).await
    }

    pub(crate) fn is_in_memory(&self) -> bool {
        matches!(self.mode, SqliteBackendMode::InMemory { .. })
    }

    pub(crate) fn clock(&self) -> &EpochClock {
        &self.clock
    }

    pub(crate) fn write_lock_wait_stats(&self) -> WriteLockWaitStats {
        self.write_stats.snapshot()
    }

    pub(crate) fn writer_pool(&self) -> &SqlitePool {
        match &self.mode {
            SqliteBackendMode::File { writer, .. } => writer,
            SqliteBackendMode::InMemory { conn } => conn,
        }
    }

    pub(crate) fn reader_pool(&self) -> &SqlitePool {
        match &self.mode {
            SqliteBackendMode::File { readers, .. } => readers,
            SqliteBackendMode::InMemory { conn } => conn,
        }
    }

    pub(crate) async fn begin_write(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Sqlite>, DbError> {
        let started = Instant::now();
        let tx = match &self.mode {
            SqliteBackendMode::File { writer, .. } => writer.begin_with("BEGIN IMMEDIATE").await?,
            SqliteBackendMode::InMemory { conn } => {
                let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
                tx.execute("PRAGMA query_only = OFF;").await?;
                tx
            }
        };
        let wait_micros = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.write_stats.record(wait_micros);
        Ok(tx)
    }

    pub(crate) async fn begin_read(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Sqlite>, DbError> {
        match &self.mode {
            SqliteBackendMode::File { readers, .. } => {
                Ok(readers.begin_with("BEGIN DEFERRED").await?)
            }
            SqliteBackendMode::InMemory { conn } => {
                let mut tx = conn.begin_with("BEGIN DEFERRED").await?;
                tx.execute("PRAGMA query_only = ON;").await?;
                Ok(tx)
            }
        }
    }

    pub(crate) async fn check_ready(&self) -> Result<(), DbError> {
        let val: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(self.reader_pool())
            .await?;
        if val == 1 {
            Ok(())
        } else {
            Err(DbError::InvalidConfig(format!(
                "unexpected SQLite readiness probe result: {val}"
            )))
        }
    }

    pub(crate) async fn close(&self) {
        match &self.mode {
            SqliteBackendMode::File { writer, readers } => {
                readers.close().await;
                writer.close().await;
            }
            SqliteBackendMode::InMemory { conn } => {
                conn.close().await;
            }
        }
    }
}

fn map_wal_open_error(err: sqlx::Error) -> DbError {
    if let sqlx::Error::Configuration(ref msg) = err {
        let s = msg.to_string();
        if let Some(rest) = s.strip_prefix("SQLite WAL mode unavailable (got `")
            && let Some(actual) = rest.strip_suffix("`)")
        {
            return DbError::WalModeUnavailable {
                actual: actual.to_owned(),
            };
        }
    }
    DbError::Database(err)
}

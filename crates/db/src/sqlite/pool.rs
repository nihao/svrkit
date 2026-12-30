//! Hardened 1-writer + N-reader SQLite WAL pool handle ([`SqlitePoolHandle`]):
//! - Preserves and validates full SQLite URI query parameters (`mode`, `cache`, `vfs`).
//! - Wires `acquire_timeout` and `busy_timeout` onto BOTH writer and reader pools.
//! - Isolates anonymous `:memory:` databases onto a unique named shared-cache URI
//!   (`file:svrkit_mem_<uuid>?mode=memory&cache=shared`) with `1` keep-alive writer connection
//!   and a separate `PRAGMA query_only = ON` reader pool, eliminating read/write self-deadlock.

use std::str::FromStr as _;
use std::sync::Arc;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};
use sqlx::{ConnectOptions as _, Executor as _};
use svrkit_core::runtime::{EpochClock, OsIdGenerator};
use svrkit_core::{IdGenerator, PrincipalId};

use crate::sqlite::config::SqlitePoolConfig;
use crate::sqlite::error::SqliteError;
use crate::sqlite::tx::SqliteTx;

/// Resolved writer and reader [`SqliteConnectOptions`] preserving validated URI query parameters.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedSqliteOptions {
    effective_uri: String,
    in_memory: bool,
    writer: SqliteConnectOptions,
    reader: SqliteConnectOptions,
}

#[cfg(test)]
impl ResolvedSqliteOptions {
    #[must_use]
    pub(crate) fn effective_uri(&self) -> &str {
        &self.effective_uri
    }

    #[must_use]
    pub(crate) const fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    #[must_use]
    pub(crate) const fn writer(&self) -> &SqliteConnectOptions {
        &self.writer
    }

    #[must_use]
    pub(crate) const fn reader(&self) -> &SqliteConnectOptions {
        &self.reader
    }
}

/// Parses and builds writer + reader [`SqliteConnectOptions`] from `config`, preserving valid
/// SQLite URI query parameters (`mode`, `cache`, `vfs`) and assigning isolated shared-cache
/// names to anonymous `:memory:` URIs.
pub(crate) fn resolve_connect_options(
    config: &SqlitePoolConfig,
) -> Result<(ResolvedSqliteOptions, u32), SqliteError> {
    let (parsed, busy_ms) = config.validate()?;
    let isolated_mem_name = if parsed.is_anonymous_in_memory() {
        Some(format!("svrkit_mem_{}", uuid::Uuid::now_v7().simple()))
    } else {
        None
    };
    let effective_uri = parsed.render_for_sqlx(isolated_mem_name.as_deref());
    let base_opts = parse_base_options(&effective_uri, config)?;

    let writer = if parsed.is_in_memory() {
        base_opts.clone()
    } else {
        base_opts
            .clone()
            .create_if_missing(parsed.writer_create_if_missing())
    };
    let reader = if parsed.is_in_memory() {
        base_opts
    } else {
        base_opts.create_if_missing(false)
    };

    Ok((
        ResolvedSqliteOptions {
            effective_uri,
            in_memory: parsed.is_in_memory(),
            writer,
            reader,
        },
        busy_ms,
    ))
}

fn parse_base_options(
    effective_uri: &str,
    config: &SqlitePoolConfig,
) -> Result<SqliteConnectOptions, SqliteError> {
    let mut opts = SqliteConnectOptions::from_str(effective_uri)
        .map_err(|err| SqliteError::InvalidConfig(format!("invalid SQLite URI options: {err}")))?
        .busy_timeout(config.busy_timeout)
        .foreign_keys(config.foreign_keys);
    if config.disable_statement_logging {
        opts = opts.disable_statement_logging();
    }
    Ok(opts)
}

/// Cloneable hardened 1-writer + N-reader SQLite connection pool handle with injected
/// [`EpochClock`] and [`IdGenerator`].
#[derive(Clone)]
pub struct SqlitePoolHandle {
    writer: SqlitePool,
    readers: SqlitePool,
    effective_uri: String,
    in_memory: bool,
    clock: EpochClock,
    id_generator: Arc<dyn IdGenerator>,
}

impl std::fmt::Debug for SqlitePoolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqlitePoolHandle")
            .field("effective_uri", &self.effective_uri)
            .field("in_memory", &self.in_memory)
            .finish()
    }
}

impl SqlitePoolHandle {
    /// Opens a hardened 1-writer + N-reader SQLite pool from `config`.
    pub async fn connect(config: SqlitePoolConfig) -> Result<Self, SqliteError> {
        let (resolved, busy_ms) = resolve_connect_options(&config)?;
        let fk_value = if config.foreign_keys { "ON" } else { "OFF" };
        let sync_sql = config.synchronous.pragma_sql();
        let autockpt = config.wal_autocheckpoint;
        let in_memory = resolved.in_memory;

        let mut writer_pool_opts = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .acquire_timeout(config.acquire_timeout);

        if in_memory {
            // Keep the single writer connection alive for the handle's lifetime so the named
            // shared-cache in-memory DB persists across reader and writer queries.
            writer_pool_opts = writer_pool_opts.idle_timeout(None).max_lifetime(None);
        }

        let writer = writer_pool_opts
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    let busy_sql = format!("PRAGMA busy_timeout = {busy_ms};");
                    conn.execute(busy_sql.as_str()).await?;
                    if !in_memory {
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
                    }
                    let tail =
                        format!("PRAGMA foreign_keys = {fk_value}; PRAGMA temp_store = MEMORY;");
                    conn.execute(tail.as_str()).await?;
                    Ok(())
                })
            })
            .after_release(|conn, _meta| {
                // `sqlx-sqlite`'s `begin_with("BEGIN IMMEDIATE")` has an extra `.await`
                // (`lock_handle`) after incrementing `transaction_depth` and before constructing
                // `sqlx::Transaction`. If that future is cancelled in that window, the connection
                // returns to the pool with `transaction_depth > 0`. Roll it back through
                // `SqliteTransactionManager::rollback` so `transaction_depth` resets to 0.
                Box::pin(async move {
                    use sqlx::TransactionManager as _;
                    while sqlx::sqlite::SqliteTransactionManager::get_transaction_depth(conn) > 0 {
                        sqlx::sqlite::SqliteTransactionManager::rollback(conn).await?;
                    }
                    Ok(true)
                })
            })
            .connect_with(resolved.writer)
            .await
            .map_err(map_wal_open_error)?;

        let reader_init = format!(
            "PRAGMA busy_timeout = {busy_ms}; \
             PRAGMA foreign_keys = {fk_value}; \
             PRAGMA temp_store = MEMORY; \
             PRAGMA query_only = ON;"
        );

        let readers_res = SqlitePoolOptions::new()
            .max_connections(config.max_read_connections)
            .acquire_timeout(config.acquire_timeout)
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
            .after_release(|conn, _meta| {
                // Mirror writer pool guard for cancelled `begin_with("BEGIN DEFERRED")` futures.
                Box::pin(async move {
                    use sqlx::TransactionManager as _;
                    while sqlx::sqlite::SqliteTransactionManager::get_transaction_depth(conn) > 0 {
                        sqlx::sqlite::SqliteTransactionManager::rollback(conn).await?;
                    }
                    Ok(true)
                })
            })
            .connect_with(resolved.reader)
            .await;

        let readers = match readers_res {
            Ok(pool) => pool,
            Err(err) => {
                writer.close().await;
                return Err(SqliteError::Database(err));
            }
        };

        Ok(Self {
            writer,
            readers,
            effective_uri: resolved.effective_uri,
            in_memory,
            clock: config.clock,
            id_generator: Arc::new(OsIdGenerator::new()),
        })
    }

    /// Convenience constructor opening an isolated shared-cache in-memory SQLite pool.
    pub async fn connect_in_memory() -> Result<Self, SqliteError> {
        Self::connect(SqlitePoolConfig::in_memory()).await
    }

    /// Overrides the [`IdGenerator`] injected into transactions opened from this handle.
    #[must_use]
    pub fn with_id_generator(mut self, id_generator: Arc<dyn IdGenerator>) -> Self {
        self.id_generator = id_generator;
        self
    }

    /// Borrows the dedicated single-connection writer [`SqlitePool`].
    #[must_use]
    pub const fn writer_pool(&self) -> &SqlitePool {
        &self.writer
    }

    /// Borrows the concurrent read-only (`PRAGMA query_only = ON`) reader [`SqlitePool`].
    #[must_use]
    pub const fn reader_pool(&self) -> &SqlitePool {
        &self.readers
    }

    /// Returns `true` when this pool targets an in-memory SQLite database.
    #[must_use]
    pub const fn is_in_memory(&self) -> bool {
        self.in_memory
    }

    /// Returns the effective normalized SQLite URI used to connect writer and reader pools.
    #[must_use]
    pub fn effective_uri(&self) -> &str {
        &self.effective_uri
    }

    /// Returns the injected [`EpochClock`].
    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Returns the injected [`IdGenerator`].
    #[must_use]
    pub fn id_generator(&self) -> &Arc<dyn IdGenerator> {
        &self.id_generator
    }

    /// Begins a serialized read-write [`SqliteTx`] (`BEGIN IMMEDIATE`) on the dedicated writer.
    pub async fn begin(&self) -> Result<SqliteTx<'static>, SqliteError> {
        self.begin_with_context(None, None).await
    }

    /// Begins a serialized read-write [`SqliteTx`] (`BEGIN IMMEDIATE`) bound to optional
    /// `principal` and `correlation_id`.
    pub async fn begin_with_context(
        &self,
        principal: Option<PrincipalId>,
        correlation_id: Option<&str>,
    ) -> Result<SqliteTx<'static>, SqliteError> {
        let tx = self.writer.begin_with("BEGIN IMMEDIATE").await?;
        let mut sqlite_tx = SqliteTx::new(tx, self.clock.clone(), Arc::clone(&self.id_generator));
        if let Some(p) = principal {
            sqlite_tx = sqlite_tx.with_principal(p);
        }
        if let Some(corr) = correlation_id {
            sqlite_tx = sqlite_tx.with_correlation_id(corr);
        }
        Ok(sqlite_tx)
    }

    /// Begins a read-only snapshot [`SqliteTx`] (`BEGIN DEFERRED` on the `query_only = ON`
    /// reader pool).
    pub async fn begin_read(&self) -> Result<SqliteTx<'static>, SqliteError> {
        let tx = self.readers.begin_with("BEGIN DEFERRED").await?;
        Ok(SqliteTx::new(
            tx,
            self.clock.clone(),
            Arc::clone(&self.id_generator),
        ))
    }

    /// Lightweight dual-pool readiness ping (`SELECT 1`) verifying both the concurrent reader pool
    /// and the dedicated single writer pool are alive and responsive.
    ///
    /// Wire into server lifecycle via `RuntimeScope::manage`:
    /// `rt.manage("sqlite", timeout, pool, |p| async move { p.ping().await }, |p| async move { p.close().await })`.
    pub async fn ping(&self) -> Result<(), SqliteError> {
        let reader_val: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.readers)
            .await?;
        if reader_val != 1 {
            return Err(SqliteError::InvalidConfig(format!(
                "unexpected SQLite reader readiness probe result: {reader_val}"
            )));
        }
        let writer_val: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.writer)
            .await?;
        if writer_val != 1 {
            return Err(SqliteError::InvalidConfig(format!(
                "unexpected SQLite writer readiness probe result: {writer_val}"
            )));
        }
        Ok(())
    }

    /// Gracefully closes the reader pool followed by the keep-alive writer pool.
    pub async fn close(&self) {
        self.readers.close().await;
        self.writer.close().await;
    }
}

fn map_wal_open_error(err: sqlx::Error) -> SqliteError {
    if let sqlx::Error::Configuration(ref msg) = err {
        let s = msg.to_string();
        if let Some(rest) = s.strip_prefix("SQLite WAL mode unavailable (got `")
            && let Some(actual) = rest.strip_suffix("`)")
        {
            return SqliteError::WalModeUnavailable {
                actual: actual.to_owned(),
            };
        }
    }
    SqliteError::Database(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_connect_options_preserves_uri_params_and_isolates_memory_dbs()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = SqlitePoolConfig::new("file:/tmp/svrkit_test.db?mode=rwc&cache=shared");
        let (resolved, _) = resolve_connect_options(&cfg)?;
        assert!(!resolved.is_in_memory());
        let writer_url = resolved.writer().to_url_lossy();
        let reader_url = resolved.reader().to_url_lossy();
        assert!(writer_url.as_str().contains("mode=rwc"));
        assert!(writer_url.as_str().contains("cache=shared"));
        assert!(reader_url.as_str().contains("cache=shared"));
        assert!(reader_url.as_str().contains("mode=rw"));

        // Two anonymous :memory: configs get distinct isolated shared-cache names.
        let (m1, _) = resolve_connect_options(&SqlitePoolConfig::in_memory())?;
        let (m2, _) = resolve_connect_options(&SqlitePoolConfig::in_memory())?;
        assert!(m1.is_in_memory());
        assert!(m2.is_in_memory());
        assert_ne!(m1.effective_uri(), m2.effective_uri());
        assert!(m1.effective_uri().contains("mode=memory"));
        assert!(m1.effective_uri().contains("cache=shared"));
        assert!(m1.effective_uri().contains("svrkit_mem_"));
        Ok(())
    }
}

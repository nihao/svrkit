//! Hardened PostgreSQL pool handle ([`PgPoolHandle`]) with `after_connect` session pinning,
//! zero extra `after_release` network RTT, startup-only 3-role verification, and lightweight
//! readiness ping.

use std::str::FromStr as _;
use std::sync::Arc;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions as _, Connection as _, Executor as _, PgPool};
use svrkit_core::runtime::{EpochClock, OsIdGenerator};
use svrkit_core::{IdGenerator, PrincipalId};

use crate::pg::config::PgPoolConfig;
use crate::pg::error::PgError;
use crate::pg::roles::{RuntimeRolePolicy, assert_runtime_role};
use crate::pg::schema::{PgSchema, PgSearchPath};
use crate::pg::tx::{PgTx, PgTxIsolation};

/// Cloneable hardened PostgreSQL connection pool handle with injected [`EpochClock`] and
/// [`IdGenerator`].
#[derive(Clone)]
pub struct PgPoolHandle {
    pool: PgPool,
    default_schema: PgSchema,
    search_path: PgSearchPath,
    clock: EpochClock,
    id_generator: Arc<dyn IdGenerator>,
}

impl std::fmt::Debug for PgPoolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgPoolHandle")
            .field("default_schema", &self.default_schema)
            .field("search_path", &self.search_path)
            .finish()
    }
}

impl PgPoolHandle {
    /// Connects a hardened PostgreSQL pool using `database_url` and `config`.
    pub async fn connect(database_url: &str, config: PgPoolConfig) -> Result<Self, PgError> {
        let connect_options = PgConnectOptions::from_str(database_url)
            .map_err(|err| PgError::InvalidConfig(format!("invalid PostgreSQL URL: {err}")))?;
        Self::connect_with_options(connect_options, config).await
    }

    /// Connects a hardened PostgreSQL pool using `config.url`.
    pub async fn connect_config(config: PgPoolConfig) -> Result<Self, PgError> {
        let url = extract_config_url(&config)?;
        Self::connect(&url, config).await
    }

    /// Connects a hardened PostgreSQL pool using pre-parsed [`PgConnectOptions`].
    pub async fn connect_with_options(
        mut connect_options: PgConnectOptions,
        config: PgPoolConfig,
    ) -> Result<Self, PgError> {
        let pool_options = build_pool_options(&config)?;
        if let Some(app_name) = config.application_name.as_deref() {
            connect_options = connect_options.application_name(app_name);
        }
        if config.disable_statement_logging {
            connect_options = connect_options.disable_statement_logging();
        }
        let pool = pool_options
            .connect_with(connect_options)
            .await
            .map_err(PgError::Database)?;

        Ok(Self {
            pool,
            default_schema: config.default_schema.clone(),
            search_path: config.search_path.clone(),
            clock: config.clock.clone(),
            id_generator: Arc::new(OsIdGenerator::new()),
        })
    }

    /// Connects a hardened PostgreSQL pool and executes startup-only 3-role `pg_catalog`
    /// verification against `role_policy`, closing the pool immediately if verification fails.
    pub async fn connect_with_role_check(
        database_url: &str,
        config: PgPoolConfig,
        role_policy: &RuntimeRolePolicy,
    ) -> Result<Self, PgError> {
        let handle = Self::connect(database_url, config).await?;
        let check = async {
            let mut conn = handle.pool.acquire().await?;
            assert_runtime_role(&mut conn, role_policy).await
        }
        .await;
        if let Err(err) = check {
            handle.pool.close().await;
            return Err(err);
        }
        Ok(handle)
    }

    /// Connects a hardened PostgreSQL pool using `config.url` and executes startup-only 3-role
    /// `pg_catalog` verification against `role_policy`, closing the pool immediately if
    /// verification fails.
    pub async fn connect_config_with_role_check(
        config: PgPoolConfig,
        role_policy: &RuntimeRolePolicy,
    ) -> Result<Self, PgError> {
        let url = extract_config_url(&config)?;
        Self::connect_with_role_check(&url, config, role_policy).await
    }

    /// Wraps an already-constructed [`sqlx::PgPool`] into a [`PgPoolHandle`].
    #[must_use]
    pub fn from_pool(
        pool: PgPool,
        default_schema: PgSchema,
        search_path: PgSearchPath,
        clock: EpochClock,
    ) -> Self {
        Self {
            pool,
            default_schema,
            search_path,
            clock,
            id_generator: Arc::new(OsIdGenerator::new()),
        }
    }

    /// Overrides the [`IdGenerator`] injected into transactions opened from this handle.
    #[must_use]
    pub fn with_id_generator(mut self, id_generator: Arc<dyn IdGenerator>) -> Self {
        self.id_generator = id_generator;
        self
    }

    /// Borrows the underlying [`sqlx::PgPool`].
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Returns the default [`PgSchema`] configured for this pool.
    #[must_use]
    pub const fn default_schema(&self) -> &PgSchema {
        &self.default_schema
    }

    /// Returns the hardened [`PgSearchPath`] configured for this pool.
    #[must_use]
    pub const fn search_path(&self) -> &PgSearchPath {
        &self.search_path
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

    /// Begins a read-write [`PgTx`] at [`PgTxIsolation::ReadCommitted`].
    pub async fn begin(&self) -> Result<PgTx<'static>, PgError> {
        self.begin_with_isolation(PgTxIsolation::ReadCommitted, None, None)
            .await
    }

    /// Begins a read-write [`PgTx`] at `isolation` with optional principal and correlation ID.
    pub async fn begin_with_isolation(
        &self,
        isolation: PgTxIsolation,
        principal: Option<PrincipalId>,
        correlation_id: Option<&str>,
    ) -> Result<PgTx<'static>, PgError> {
        let tx = self.pool.begin_with(isolation.begin_write_sql()).await?;
        let mut pg_tx = PgTx::new(
            tx,
            self.default_schema.clone(),
            self.clock.clone(),
            Arc::clone(&self.id_generator),
        );
        if let Some(p) = principal {
            pg_tx = pg_tx.with_principal(p);
        }
        if let Some(corr) = correlation_id {
            pg_tx = pg_tx.with_correlation_id(corr);
        }
        Ok(pg_tx)
    }

    /// Begins a `REPEATABLE READ READ ONLY` snapshot [`PgTx`].
    pub async fn begin_read(&self) -> Result<PgTx<'static>, PgError> {
        let tx = self
            .pool
            .begin_with(PgTxIsolation::RepeatableRead.begin_read_sql())
            .await?;
        Ok(PgTx::new(
            tx,
            self.default_schema.clone(),
            self.clock.clone(),
            Arc::clone(&self.id_generator),
        ))
    }

    /// Lightweight readiness ping (`SELECT 1`) with zero `pg_catalog` role audit overhead.
    ///
    /// Wire into server lifecycle via `RuntimeScope::manage`:
    /// `rt.manage("postgres", timeout, pool, |p| async move { p.ping().await }, |p| async move { p.close().await })`.
    pub async fn ping(&self) -> Result<(), PgError> {
        let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(&self.pool).await?;
        Ok(())
    }

    /// Gracefully closes the underlying pool.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

fn extract_config_url(config: &PgPoolConfig) -> Result<String, PgError> {
    config
        .url
        .as_ref()
        .map(|s| s.expose_secret().to_owned())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| PgError::InvalidConfig("PgPoolConfig.url is required".to_owned()))
}

/// Builds hardened [`PgPoolOptions`] with `after_connect` session pinning (`pg_catalog` first +
/// clamped timeouts) and **zero extra `after_release` network RTT** (local buffer trim only).
pub(crate) fn build_pool_options(config: &PgPoolConfig) -> Result<PgPoolOptions, PgError> {
    config.validate()?;
    let init_sql = config.build_session_init_sql();

    let opts = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(config.acquire_timeout)
        .idle_timeout(config.idle_timeout)
        .max_lifetime(config.max_lifetime)
        .test_before_acquire(config.test_before_acquire)
        .after_connect(move |conn, _meta| {
            let sql = init_sql.clone();
            Box::pin(async move { conn.execute(sql.as_str()).await.map(|_| ()) })
        })
        .after_release(|conn, _meta| {
            // Zero extra network RTT on pool return: sqlx locally tracks transaction depth and
            // rolls back uncommitted work automatically; shrink buffers locally to bound memory.
            conn.shrink_buffers();
            Box::pin(async { Ok(true) })
        });

    Ok(opts)
}

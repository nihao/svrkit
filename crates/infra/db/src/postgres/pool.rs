//! Hardened `PgPoolOptions`, session-pinned connections, read-only snapshots, and readiness probes.

use std::str::FromStr as _;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Executor as _, PgPool, Postgres, Transaction};
use svrkit_runtime::EpochClock;

use crate::config::{
    PgPoolConfig, PgSearchPath, build_after_release_health_sql, build_session_init_sql,
};
use crate::error::DbError;
use crate::postgres::roles::{RuntimeRolePolicy, assert_runtime_role};

pub(crate) struct PgHandle {
    pool: PgPool,
    search_path: PgSearchPath,
    role_policy: Option<RuntimeRolePolicy>,
    clock: EpochClock,
}

impl PgHandle {
    pub(crate) async fn connect(
        database_url: &str,
        config: PgPoolConfig,
        role_policy: Option<RuntimeRolePolicy>,
    ) -> Result<Self, DbError> {
        let pool = match &role_policy {
            Some(policy) => connect_pool_with_role_check(database_url, &config, policy).await?,
            None => connect_pool(database_url, &config).await?,
        };
        Ok(Self {
            pool,
            search_path: config.session.search_path,
            role_policy,
            clock: config.clock,
        })
    }

    pub(crate) fn from_pool(pool: PgPool, search_path: PgSearchPath, clock: EpochClock) -> Self {
        Self {
            pool,
            search_path,
            role_policy: None,
            clock,
        }
    }

    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub(crate) fn clock(&self) -> &EpochClock {
        &self.clock
    }

    pub(crate) async fn begin_write(&self) -> Result<Transaction<'static, Postgres>, DbError> {
        Ok(self.pool.begin().await?)
    }

    pub(crate) async fn begin_read(&self) -> Result<Transaction<'static, Postgres>, DbError> {
        Ok(begin_read_snapshot(&self.pool).await?)
    }

    pub(crate) async fn begin_with(
        &self,
        begin_sql: &'static str,
    ) -> Result<Transaction<'static, Postgres>, DbError> {
        Ok(self.pool.begin_with(begin_sql).await?)
    }

    pub(crate) async fn check_ready(&self) -> Result<(), DbError> {
        check_database_readiness(&self.pool, &self.search_path, self.role_policy.as_ref()).await
    }

    pub(crate) async fn close(&self) {
        self.pool.close().await;
    }
}

/// Builds hardened [`PgPoolOptions`] with `after_connect` session pinning (`pg_catalog` first +
/// clamped timeouts) and `after_release` cleanliness verification.
pub fn hardened_pool_options(config: &PgPoolConfig) -> Result<PgPoolOptions, DbError> {
    config.validate()?;
    let init_sql = build_session_init_sql(&config.session);
    let release_sql = build_after_release_health_sql(&config.session.search_path);

    let mut opts = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .min_connections(config.min_connections)
        .acquire_timeout(config.acquire_timeout)
        .idle_timeout(config.idle_timeout)
        .max_lifetime(config.max_lifetime)
        .test_before_acquire(config.test_before_acquire);

    opts = opts
        .after_connect(move |conn, _meta| {
            let sql = init_sql.clone();
            Box::pin(async move { conn.execute(sql.as_str()).await.map(|_| ()) })
        })
        .after_release(move |conn, _meta| {
            let sql = release_sql.clone();
            Box::pin(async move { check_connection_clean(conn, &sql).await })
        });

    Ok(opts)
}

/// Parses `database_url`, applies [`PgPoolConfig`], and connects a hardened [`PgPool`].
pub async fn connect_pool(database_url: &str, config: &PgPoolConfig) -> Result<PgPool, DbError> {
    config.validate()?;
    let connect_options = PgConnectOptions::from_str(database_url)
        .map_err(|err| DbError::InvalidConfig(format!("invalid PostgreSQL URL: {err}")))?;
    connect_pool_with_options(connect_options, config).await
}

/// Connects a hardened [`PgPool`] using pre-parsed [`PgConnectOptions`].
pub async fn connect_pool_with_options(
    mut connect_options: PgConnectOptions,
    config: &PgPoolConfig,
) -> Result<PgPool, DbError> {
    use sqlx::ConnectOptions as _;

    config.validate()?;
    if let Some(app_name) = &config.application_name {
        connect_options = connect_options.application_name(app_name);
    }
    if config.disable_statement_logging {
        connect_options = connect_options.disable_statement_logging();
    }
    hardened_pool_options(config)?
        .connect_with(connect_options)
        .await
        .map_err(DbError::Database)
}

/// Connects a hardened [`PgPool`] and immediately validates the connected role against
/// `role_policy`, closing the pool if validation fails.
pub async fn connect_pool_with_role_check(
    database_url: &str,
    config: &PgPoolConfig,
    role_policy: &RuntimeRolePolicy,
) -> Result<PgPool, DbError> {
    role_policy.validate()?;
    let pool = connect_pool(database_url, config).await?;
    let check = async {
        let mut conn = pool.acquire().await?;
        assert_runtime_role(&mut conn, role_policy).await
    }
    .await;
    if let Err(err) = check {
        pool.close().await;
        return Err(err);
    }
    Ok(pool)
}

/// Executes the `after_release` cleanliness SQL via PostgreSQL's simple query protocol.
pub async fn check_connection_clean(
    conn: &mut sqlx::PgConnection,
    health_sql: &str,
) -> Result<bool, sqlx::Error> {
    let row = conn.fetch_one(health_sql).await?;
    sqlx::Row::try_get::<bool, _>(&row, 0)
}

/// Executes a minimal `SELECT 1` liveness ping against `pool`.
pub async fn ping_pool(pool: &PgPool) -> Result<(), DbError> {
    let _: i32 = sqlx::query_scalar("SELECT 1").fetch_one(pool).await?;
    Ok(())
}

/// Begins a `REPEATABLE READ READ ONLY` snapshot transaction on `pool`.
pub async fn begin_read_snapshot(
    pool: &PgPool,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
}

/// Verifies that a pooled connection has the exact configured `search_path` and passes any
/// optional [`RuntimeRolePolicy`].
pub async fn check_database_readiness(
    pool: &PgPool,
    expected_search_path: &PgSearchPath,
    role_policy: Option<&RuntimeRolePolicy>,
) -> Result<(), DbError> {
    let mut conn = pool.acquire().await?;
    let expected = expected_search_path.expected_setting();
    let pinned: bool = sqlx::query_scalar(
        "SELECT COALESCE(pg_catalog.current_setting('search_path') = $1, false)",
    )
    .bind(&expected)
    .fetch_one(&mut *conn)
    .await?;
    if !pinned {
        return Err(DbError::SearchPathNotPinned);
    }
    if let Some(policy) = role_policy {
        assert_runtime_role(&mut conn, policy).await?;
    }
    Ok(())
}

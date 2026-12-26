//! Hardened `PgPoolOptions`, connection helpers, read-only snapshots, and readiness probes.

use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Executor as _, PgPool, Postgres, Transaction};
use svrkit_runtime::{ProbeCheckResult, ProbeSpec, ReadinessRegistrationError, ReadinessRegistry};

use crate::error::PgError;
use crate::identifier::{MAX_PG_IDENTIFIER_LEN, QualifiedTable};
use crate::migrations::{ExpectedMigration, verify_migration_inventory};
use crate::roles::{RuntimeRolePolicy, assert_runtime_role};
use crate::session::{PgSessionConfig, build_session_init_sql};

/// Default pool acquire timeout (`2s`).
pub const DEFAULT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default pool idle connection timeout (`5m`).
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Default pool maximum connection lifetime (`30m`).
pub const DEFAULT_POOL_MAX_LIFETIME: Duration = Duration::from_secs(1800);

/// SQL executed inside `after_release` to reject connections returned with mutated `search_path`,
/// read-only session state, an assigned transaction ID, or an open/dirty transaction.
pub const AFTER_RELEASE_HEALTH_SQL: &str = "SELECT \
    pg_catalog.current_setting('search_path') = 'pg_catalog' \
    AND pg_catalog.current_setting('transaction_read_only') = 'off' \
    AND pg_catalog.pg_current_xact_id_if_assigned() IS NULL \
    AND pg_catalog.now() = pg_catalog.statement_timestamp()";

/// Value-typed configuration for constructing a hardened [`PgPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPoolConfig {
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
    pub test_before_acquire: bool,
    pub application_name: Option<String>,
    pub disable_statement_logging: bool,
    pub session: PgSessionConfig,
}

impl PgPoolConfig {
    /// Hardened runtime pool defaults: `search_path = pg_catalog`, bounded timeouts,
    /// `disable_statement_logging = true`, and `after_release` dirty-session verification.
    #[must_use]
    pub const fn hardened(max_connections: u32) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: true,
            session: PgSessionConfig::hardened(),
        }
    }

    /// Administrative pool defaults: pins `search_path = pg_catalog` and checks `after_release`
    /// cleanliness without imposing short query/lock timeouts.
    #[must_use]
    pub const fn admin(max_connections: u32) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: false,
            session: PgSessionConfig::admin(),
        }
    }

    #[must_use]
    pub const fn with_min_connections(mut self, min_connections: u32) -> Self {
        self.min_connections = min_connections;
        self
    }

    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_max_lifetime(mut self, lifetime: Option<Duration>) -> Self {
        self.max_lifetime = lifetime;
        self
    }

    #[must_use]
    pub const fn with_test_before_acquire(mut self, enabled: bool) -> Self {
        self.test_before_acquire = enabled;
        self
    }

    #[must_use]
    pub fn with_application_name(mut self, name: impl Into<String>) -> Self {
        self.application_name = Some(name.into());
        self
    }

    #[must_use]
    pub const fn with_disable_statement_logging(mut self, disabled: bool) -> Self {
        self.disable_statement_logging = disabled;
        self
    }

    #[must_use]
    pub const fn with_session(mut self, session: PgSessionConfig) -> Self {
        self.session = session;
        self
    }

    /// Validates pool bounds and `application_name` before constructing `PgPoolOptions`.
    pub fn validate(&self) -> Result<(), PgError> {
        if self.max_connections == 0 {
            return Err(PgError::InvalidPoolSize);
        }
        if self.min_connections > self.max_connections {
            return Err(PgError::InvalidMinConnections {
                min: self.min_connections,
                max: self.max_connections,
            });
        }
        if self.acquire_timeout.is_zero() {
            return Err(PgError::InvalidAcquireTimeout);
        }
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            return Err(PgError::InvalidApplicationName);
        }
        Ok(())
    }
}

/// Builds hardened [`PgPoolOptions`] with:
/// - `after_connect`: pins `search_path = pg_catalog` and configured session timeouts on every
///   connection;
/// - `after_release`: verifies `search_path = 'pg_catalog'`, `transaction_read_only = 'off'`, and
///   `now() = statement_timestamp()` (evicting dirty/tainted connections before reuse).
pub fn hardened_pool_options(config: &PgPoolConfig) -> Result<PgPoolOptions, PgError> {
    config.validate()?;
    let init_sql = build_session_init_sql(&config.session);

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
        .after_release(|conn, _meta| Box::pin(check_connection_clean(conn)));

    Ok(opts)
}

/// Parses `database_url`, applies [`PgPoolConfig`] options, and connects a hardened [`PgPool`].
pub async fn connect_pool(database_url: &str, config: &PgPoolConfig) -> Result<PgPool, PgError> {
    config.validate()?;
    let connect_options =
        PgConnectOptions::from_str(database_url).map_err(PgError::InvalidDatabaseUrl)?;
    connect_pool_with_options(connect_options, config).await
}

/// Connects a hardened [`PgPool`] using pre-parsed [`PgConnectOptions`].
pub async fn connect_pool_with_options(
    mut connect_options: PgConnectOptions,
    config: &PgPoolConfig,
) -> Result<PgPool, PgError> {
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
        .map_err(PgError::Database)
}

/// Connects a hardened [`PgPool`] and immediately validates the connected role against
/// `role_policy`, closing the pool before returning if validation fails.
pub async fn connect_pool_with_role_check(
    database_url: &str,
    config: &PgPoolConfig,
    role_policy: &RuntimeRolePolicy,
) -> Result<PgPool, PgError> {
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

/// Executes [`AFTER_RELEASE_HEALTH_SQL`] using PostgreSQL's simple query protocol (matching
/// `after_release`) so `now() = statement_timestamp()` is evaluated within a single implicit
/// statement transaction on clean connections.
pub async fn check_connection_clean(conn: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    let row = conn.fetch_one(AFTER_RELEASE_HEALTH_SQL).await?;
    sqlx::Row::try_get::<bool, _>(&row, 0)
}

/// Executes a minimal `SELECT 1` liveness ping against `pool`.
pub async fn ping_pool(pool: &PgPool) -> Result<(), PgError> {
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

/// Configuration for [`check_database_readiness`] and [`database_readiness_probe`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadinessCheckConfig {
    /// Optional least-privilege runtime role policy to verify on readiness checks.
    pub role_policy: Option<RuntimeRolePolicy>,
    /// Optional `(ledger_table, expected_migrations)` inventory to audit on readiness checks.
    pub migrations: Option<(QualifiedTable, Vec<ExpectedMigration>)>,
}

impl ReadinessCheckConfig {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn with_role_policy(mut self, policy: RuntimeRolePolicy) -> Self {
        self.role_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn with_migrations(
        mut self,
        ledger_table: QualifiedTable,
        expected: Vec<ExpectedMigration>,
    ) -> Self {
        self.migrations = Some((ledger_table, expected));
        self
    }
}

/// Performs a full PostgreSQL readiness check:
/// 1. Acquires a connection and asserts `search_path = 'pg_catalog'`.
/// 2. Verifies the optional [`RuntimeRolePolicy`].
/// 3. Verifies the optional migration inventory against the database ledger.
pub async fn check_database_readiness(
    pool: &PgPool,
    config: &ReadinessCheckConfig,
) -> Result<(), PgError> {
    let mut conn = pool.acquire().await?;
    let pinned: bool = sqlx::query_scalar(
        "SELECT COALESCE( \
             pg_catalog.current_setting('search_path') = 'pg_catalog' \
             AND pg_catalog.current_schema() = 'pg_catalog', \
             false \
         )",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !pinned {
        return Err(PgError::SearchPathNotPinned);
    }

    if let Some(policy) = &config.role_policy {
        assert_runtime_role(&mut conn, policy).await?;
    }

    if let Some((ledger_table, expected)) = &config.migrations {
        verify_migration_inventory(&mut conn, ledger_table, expected).await?;
    }

    Ok(())
}

/// Converts a PostgreSQL readiness check into a sanitized [`ProbeCheckResult`] compatible with
/// `svrkit_runtime::ReadinessState::record_result`.
///
/// Emits only static diagnostic category strings so connection URLs, hostnames, or raw SQL errors
/// never leak through readiness snapshots. To register directly on a [`ReadinessRegistry`], use
/// [`register_database_readiness_probe`].
pub fn database_readiness_probe(
    pool: PgPool,
    config: ReadinessCheckConfig,
) -> impl Fn() -> Pin<Box<dyn Future<Output = ProbeCheckResult> + Send>> + Send + Sync + 'static {
    move || {
        let pool = pool.clone();
        let config = config.clone();
        Box::pin(async move {
            match check_database_readiness_sanitized(&pool, &config).await {
                Ok(()) => ProbeCheckResult::Healthy,
                Err(code) => ProbeCheckResult::Failed(code.to_owned()),
            }
        })
    }
}

/// Registers a sanitized PostgreSQL readiness probe directly on `registry` using `spec`.
///
/// Emits only static diagnostic category strings (`postgres_search_path_not_pinned`,
/// `postgres_runtime_role_invalid`, `postgres_schema_mismatch`, `postgres_corrupt_fact`, or
/// `postgres_unavailable`) so connection URLs, hostnames, or raw SQL errors never leak.
pub fn register_database_readiness_probe(
    registry: &ReadinessRegistry,
    spec: ProbeSpec,
    pool: PgPool,
    config: ReadinessCheckConfig,
) -> Result<(), ReadinessRegistrationError> {
    registry.register_probe(spec, move || {
        let pool = pool.clone();
        let config = config.clone();
        async move { check_database_readiness_sanitized(&pool, &config).await }
    })
}

async fn check_database_readiness_sanitized(
    pool: &PgPool,
    config: &ReadinessCheckConfig,
) -> Result<(), &'static str> {
    match check_database_readiness(pool, config).await {
        Ok(()) => Ok(()),
        Err(PgError::SearchPathNotPinned) => Err("postgres_search_path_not_pinned"),
        Err(PgError::UnsafeRuntimeRole { .. }) => Err("postgres_runtime_role_invalid"),
        Err(PgError::SchemaMismatch(_)) => Err("postgres_schema_mismatch"),
        Err(PgError::Corrupt(_)) => Err("postgres_corrupt_fact"),
        Err(_) => Err("postgres_unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_config_validation_enforces_bounds() {
        assert!(PgPoolConfig::hardened(4).validate().is_ok());
        assert!(PgPoolConfig::admin(2).validate().is_ok());

        assert!(matches!(
            PgPoolConfig::hardened(0).validate(),
            Err(PgError::InvalidPoolSize)
        ));
        assert!(matches!(
            PgPoolConfig::hardened(2).with_min_connections(3).validate(),
            Err(PgError::InvalidMinConnections { min: 3, max: 2 })
        ));
        assert!(matches!(
            PgPoolConfig::hardened(2)
                .with_acquire_timeout(Duration::ZERO)
                .validate(),
            Err(PgError::InvalidAcquireTimeout)
        ));
        assert!(matches!(
            PgPoolConfig::hardened(2)
                .with_application_name("   ")
                .validate(),
            Err(PgError::InvalidApplicationName)
        ));
        assert!(matches!(
            PgPoolConfig::hardened(2)
                .with_application_name("app\nname")
                .validate(),
            Err(PgError::InvalidApplicationName)
        ));
        assert!(
            PgPoolConfig::hardened(2)
                .with_application_name("svc-api")
                .validate()
                .is_ok()
        );
    }

    #[test]
    fn hardened_pool_options_rejects_invalid_config_and_builds_valid_config() {
        assert!(hardened_pool_options(&PgPoolConfig::hardened(0)).is_err());
        assert!(hardened_pool_options(&PgPoolConfig::hardened(8)).is_ok());
    }
}

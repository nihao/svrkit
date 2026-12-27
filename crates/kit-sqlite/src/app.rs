//! Modular SQLite service application assembly ([`SqliteAppModule`], [`SqliteServiceApp`]).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use svrkit_axum::{HttpPolicyConfig, RouterPolicyExt as _};
use svrkit_core::runtime::{Lifecycle, ReadinessRegistrationError, ReadinessRegistry};
use svrkit_server::{Server, ServerConfig, ServerError, ServerParts, StartupContext};
use svrkit_sqlite::{
    MigrationReport, SqliteError, SqliteMigration, SqlitePoolHandle, apply_migrations,
    idempotency_migration,
};
use svrkit_tower::RequestContextConfig;

/// Default timeout for the lightweight SQLite readiness probe (`2s`).
pub const DEFAULT_SQLITE_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Registers a [`SqlitePoolHandle`]'s readiness probe and Stage 4 LIFO `pool.close().await` hook
/// onto `ctx` in a single call.
pub fn manage_sqlite_pool(
    ctx: &StartupContext,
    pool: SqlitePoolHandle,
    probe_timeout: Duration,
) -> Result<SqlitePoolHandle, ReadinessRegistrationError> {
    pool.register_readiness_probe(&ctx.readiness, "sqlite", probe_timeout)?;
    let close_pool = pool.clone();
    ctx.on_close(move || async move {
        close_pool.close().await;
    });
    Ok(pool)
}

/// Errors returned while assembling or starting a [`SqliteServiceApp`].
#[derive(Debug)]
pub enum SqliteKitError {
    Sqlite(SqliteError),
    Readiness(ReadinessRegistrationError),
}

impl fmt::Display for SqliteKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(err) => write!(f, "SQLite error: {err}"),
            Self::Readiness(err) => write!(f, "readiness probe registration failed: {err}"),
        }
    }
}

impl std::error::Error for SqliteKitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(err) => Some(err),
            Self::Readiness(err) => Some(err),
        }
    }
}

impl From<SqliteError> for SqliteKitError {
    fn from(err: SqliteError) -> Self {
        Self::Sqlite(err)
    }
}

impl From<ReadinessRegistrationError> for SqliteKitError {
    fn from(err: ReadinessRegistrationError) -> Self {
        Self::Readiness(err)
    }
}

/// Pluggable application module declaring SQLite migrations and Axum routes.
pub trait SqliteAppModule<S = ()>: Send + Sync
where
    S: Clone + Send + Sync + 'static,
{
    /// Stable module name used in diagnostics.
    fn name(&self) -> &'static str;

    /// Declares SQLite migrations owned by this module.
    fn migrations(&self) -> Vec<SqliteMigration> {
        Vec::new()
    }

    /// Registers this module's routes onto `router`.
    fn register_routes(&self, router: Router<S>) -> Router<S>;
}

/// Lean SQLite service builder wiring [`SqlitePoolHandle`], startup migrations,
/// [`RequestContextConfig`], [`HttpPolicyConfig`], [`ReadinessRegistry`], and [`Server`]
/// (100% private fields).
pub struct SqliteServiceApp<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    service_name: String,
    version: String,
    pool: SqlitePoolHandle,
    include_idempotency_migration: bool,
    http_policy: HttpPolicyConfig,
    db_probe_timeout: Duration,
    modules: Vec<Box<dyn SqliteAppModule<S>>>,
    extra_migrations: Vec<SqliteMigration>,
}

impl<S> SqliteServiceApp<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates a new [`SqliteServiceApp`] with production HTTP defaults and the built-in
    /// `svrkit-sqlite` idempotency (version `1`) migration enabled.
    #[must_use]
    pub fn new(
        service_name: impl Into<String>,
        version: impl Into<String>,
        pool: SqlitePoolHandle,
    ) -> Self {
        Self {
            service_name: service_name.into(),
            version: version.into(),
            pool,
            include_idempotency_migration: true,
            http_policy: HttpPolicyConfig::default(),
            db_probe_timeout: DEFAULT_SQLITE_PROBE_TIMEOUT,
            modules: Vec::new(),
            extra_migrations: Vec::new(),
        }
    }

    /// Enables or disables registering the built-in `idempotency_receipts` migration (version `1`).
    #[must_use]
    pub const fn with_idempotency_migration(mut self, enabled: bool) -> Self {
        self.include_idempotency_migration = enabled;
        self
    }

    /// Overrides the [`HttpPolicyConfig`] applied via [`svrkit_axum::RouterPolicyExt::with_http_policy`].
    #[must_use]
    pub fn with_http_policy(mut self, policy: HttpPolicyConfig) -> Self {
        self.http_policy = policy;
        self
    }

    /// Overrides the outer [`RequestContextConfig`] on [`HttpPolicyConfig`].
    #[must_use]
    pub fn with_request_context(mut self, config: RequestContextConfig) -> Self {
        self.http_policy = self.http_policy.with_request_context(Some(config));
        self
    }

    /// Overrides the lightweight SQLite readiness probe timeout.
    #[must_use]
    pub const fn with_db_probe_timeout(mut self, timeout: Duration) -> Self {
        self.db_probe_timeout = timeout;
        self
    }

    /// Registers a [`SqliteAppModule`] contributing migrations and HTTP routes.
    #[must_use]
    pub fn with_module<M>(mut self, module: M) -> Self
    where
        M: SqliteAppModule<S> + 'static,
    {
        self.modules.push(Box::new(module));
        self
    }

    /// Registers additional explicit [`SqliteMigration`]s.
    #[must_use]
    pub fn with_extra_migrations(
        mut self,
        migrations: impl IntoIterator<Item = SqliteMigration>,
    ) -> Self {
        self.extra_migrations.extend(migrations);
        self
    }

    /// Collects all migrations (built-in idempotency + registered modules + extra migrations)
    /// sorted by ascending version.
    #[must_use]
    pub fn collect_migrations(&self) -> Vec<SqliteMigration> {
        let mut all = Vec::new();
        if self.include_idempotency_migration {
            all.push(idempotency_migration(1));
        }
        for module in &self.modules {
            all.extend(module.migrations());
        }
        all.extend(self.extra_migrations.iter().cloned());
        all.sort_by_key(SqliteMigration::version);
        all
    }

    /// Executes all declared migrations atomically against SQLite.
    pub async fn run_migrations(&self) -> Result<MigrationReport, SqliteError> {
        let migrations = self.collect_migrations();
        apply_migrations(&self.pool, &migrations).await
    }

    /// Assembles the hardened Axum [`Router`] using an externally supplied [`ReadinessRegistry`].
    pub fn build_router_with_readiness(
        self,
        state: S,
        readiness: &ReadinessRegistry,
    ) -> Result<Router, SqliteKitError> {
        self.pool
            .register_readiness_probe(readiness, "sqlite", self.db_probe_timeout)?;

        let mut router = Router::<S>::new();
        for module in &self.modules {
            router = module.register_routes(router);
        }

        Ok(router
            .with_state(state)
            .with_health_routes(self.service_name, self.version, readiness)
            .with_http_policy(self.http_policy))
    }

    /// Assembles the hardened Axum [`Router`] with a fresh [`Lifecycle`] and [`ReadinessRegistry`].
    pub fn build_router(
        self,
        state: S,
    ) -> Result<(Router, ReadinessRegistry, Arc<Lifecycle>), SqliteKitError> {
        let lifecycle = Arc::new(Lifecycle::default());
        let readiness = ReadinessRegistry::new(lifecycle.signal());
        let router = self.build_router_with_readiness(state, &readiness)?;
        Ok((router, readiness, lifecycle))
    }

    /// Runs migrations, wires [`ReadinessRegistry`] + Stage 4 pool close on shutdown, and serves
    /// via [`svrkit_server::Server`].
    pub async fn serve(
        self,
        bind: SocketAddr,
        state: S,
    ) -> Result<(), ServerError<SqliteKitError>> {
        self.serve_with_server(Server::new(bind), state).await
    }

    /// Runs migrations, initializes the server from `config`, wires [`ReadinessRegistry`] +
    /// Stage 4 pool close on shutdown, and serves via [`svrkit_server::Server`].
    pub async fn serve_with_config(
        self,
        config: &ServerConfig,
        state: S,
    ) -> Result<(), ServerError<SqliteKitError>> {
        let server = Server::from_config(config).map_err(|err| {
            ServerError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err))
        })?;
        self.serve_with_server(server, state).await
    }

    async fn serve_with_server(
        self,
        server: Server,
        state: S,
    ) -> Result<(), ServerError<SqliteKitError>> {
        self.run_migrations()
            .await
            .map_err(|err| ServerError::Build(err.into()))?;
        let pool_for_shutdown = self.pool.clone();

        server
            .run(move |ctx| async move {
                let router = self.build_router_with_readiness(state, &ctx.readiness)?;
                let parts = ServerParts::from_router(router, ctx.lifecycle).with_on_close(
                    move || async move {
                        pool_for_shutdown.close().await;
                    },
                );
                Ok(parts)
            })
            .await
    }
}

//! Modular PostgreSQL service application assembly ([`PgAppModule`], [`PgServiceApp`]).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use svrkit_axum::{HttpPolicyConfig, RouterPolicyExt as _};
use svrkit_core::runtime::{Lifecycle, ReadinessRegistrationError, ReadinessRegistry};
use svrkit_pg::{
    MigrationReport, PgError, PgMigration, PgPoolHandle, PgSchema, apply_migrations,
    idempotency_migration,
};
use svrkit_server::{Server, ServerConfig, ServerError, ServerParts, StartupContext};
use svrkit_tower::RequestContextConfig;

/// Default timeout for the lightweight PostgreSQL readiness probe (`2s`).
pub const DEFAULT_PG_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Registers a [`PgPoolHandle`]'s readiness probe and Stage 4 LIFO `pool.close().await` hook onto
/// `ctx` in a single call.
pub fn manage_pg_pool(
    ctx: &StartupContext,
    pool: PgPoolHandle,
    probe_timeout: Duration,
) -> Result<PgPoolHandle, ReadinessRegistrationError> {
    pool.register_readiness_probe(&ctx.readiness, "postgres", probe_timeout)?;
    let close_pool = pool.clone();
    ctx.on_close(move || async move {
        close_pool.close().await;
    });
    Ok(pool)
}

/// Errors returned while assembling or starting a [`PgServiceApp`].
#[derive(Debug)]
pub enum PgKitError {
    Pg(PgError),
    Readiness(ReadinessRegistrationError),
}

impl fmt::Display for PgKitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pg(err) => write!(f, "PostgreSQL error: {err}"),
            Self::Readiness(err) => write!(f, "readiness probe registration failed: {err}"),
        }
    }
}

impl std::error::Error for PgKitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pg(err) => Some(err),
            Self::Readiness(err) => Some(err),
        }
    }
}

impl From<PgError> for PgKitError {
    fn from(err: PgError) -> Self {
        Self::Pg(err)
    }
}

impl From<ReadinessRegistrationError> for PgKitError {
    fn from(err: ReadinessRegistrationError) -> Self {
        Self::Readiness(err)
    }
}

/// Pluggable application module declaring schema-qualified migrations and Axum routes.
pub trait PgAppModule<S = ()>: Send + Sync
where
    S: Clone + Send + Sync + 'static,
{
    /// Stable module name used in diagnostics.
    fn name(&self) -> &'static str;

    /// Declares schema-qualified PostgreSQL migrations owned by this module.
    fn migrations(&self, _schema: &PgSchema) -> Result<Vec<PgMigration>, PgError> {
        Ok(Vec::new())
    }

    /// Registers this module's routes onto `router`.
    fn register_routes(&self, router: Router<S>) -> Router<S>;
}

/// Lean PostgreSQL service builder wiring [`PgPoolHandle`], schema-qualified migrations,
/// [`RequestContextConfig`], [`HttpPolicyConfig`], [`ReadinessRegistry`], and [`Server`]
/// (100% private fields).
pub struct PgServiceApp<S = ()>
where
    S: Clone + Send + Sync + 'static,
{
    service_name: String,
    version: String,
    pool: PgPoolHandle,
    schema: PgSchema,
    include_idempotency_migration: bool,
    http_policy: HttpPolicyConfig,
    db_probe_timeout: Duration,
    modules: Vec<Box<dyn PgAppModule<S>>>,
    extra_migrations: Vec<PgMigration>,
}

impl<S> PgServiceApp<S>
where
    S: Clone + Send + Sync + 'static,
{
    /// Creates a new [`PgServiceApp`] targeting `pool.default_schema()` with production HTTP
    /// defaults and the `svrkit-pg` idempotency infrastructure migration enabled.
    #[must_use]
    pub fn new(
        service_name: impl Into<String>,
        version: impl Into<String>,
        pool: PgPoolHandle,
    ) -> Self {
        let schema = pool.default_schema().clone();
        Self {
            service_name: service_name.into(),
            version: version.into(),
            pool,
            schema,
            include_idempotency_migration: true,
            http_policy: HttpPolicyConfig::default(),
            db_probe_timeout: DEFAULT_PG_PROBE_TIMEOUT,
            modules: Vec::new(),
            extra_migrations: Vec::new(),
        }
    }

    /// Overrides the target [`PgSchema`] for migrations.
    #[must_use]
    pub fn with_schema(mut self, schema: PgSchema) -> Self {
        self.schema = schema;
        self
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

    /// Overrides the lightweight PostgreSQL readiness probe timeout.
    #[must_use]
    pub const fn with_db_probe_timeout(mut self, timeout: Duration) -> Self {
        self.db_probe_timeout = timeout;
        self
    }

    /// Registers a [`PgAppModule`] contributing migrations and HTTP routes.
    #[must_use]
    pub fn with_module<M>(mut self, module: M) -> Self
    where
        M: PgAppModule<S> + 'static,
    {
        self.modules.push(Box::new(module));
        self
    }

    /// Registers additional explicit [`PgMigration`]s.
    #[must_use]
    pub fn with_extra_migrations(
        mut self,
        migrations: impl IntoIterator<Item = PgMigration>,
    ) -> Self {
        self.extra_migrations.extend(migrations);
        self
    }

    /// Collects all migrations (built-in idempotency + registered modules + extra migrations)
    /// sorted by ascending version.
    pub fn collect_migrations(&self) -> Result<Vec<PgMigration>, PgError> {
        let mut all = Vec::new();
        if self.include_idempotency_migration {
            all.push(idempotency_migration(&self.schema, 1)?);
        }
        for module in &self.modules {
            all.extend(module.migrations(&self.schema)?);
        }
        all.extend(self.extra_migrations.iter().cloned());
        all.sort_by_key(PgMigration::version);
        Ok(all)
    }

    /// Executes all declared migrations atomically against PostgreSQL.
    pub async fn run_migrations(&self) -> Result<MigrationReport, PgError> {
        let migrations = self.collect_migrations()?;
        apply_migrations(&self.pool, &self.schema, &migrations).await
    }

    /// Assembles the hardened Axum [`Router`] using an externally supplied [`ReadinessRegistry`].
    pub fn build_router_with_readiness(
        self,
        state: S,
        readiness: &ReadinessRegistry,
    ) -> Result<Router, PgKitError> {
        self.pool
            .register_readiness_probe(readiness, "postgres", self.db_probe_timeout)?;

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
    ) -> Result<(Router, ReadinessRegistry, Arc<Lifecycle>), PgKitError> {
        let lifecycle = Arc::new(Lifecycle::default());
        let readiness = ReadinessRegistry::new(lifecycle.signal());
        let router = self.build_router_with_readiness(state, &readiness)?;
        Ok((router, readiness, lifecycle))
    }

    /// Runs migrations, wires [`ReadinessRegistry`] + Stage 4 pool close on shutdown, and serves
    /// via [`svrkit_server::Server`].
    pub async fn serve(self, bind: SocketAddr, state: S) -> Result<(), ServerError<PgKitError>> {
        self.serve_with_server(Server::new(bind), state).await
    }

    /// Runs migrations, initializes the server from `config`, wires [`ReadinessRegistry`] +
    /// Stage 4 pool close on shutdown, and serves via [`svrkit_server::Server`].
    pub async fn serve_with_config(
        self,
        config: &ServerConfig,
        state: S,
    ) -> Result<(), ServerError<PgKitError>> {
        let server = Server::from_config(config).map_err(|err| {
            ServerError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, err))
        })?;
        self.serve_with_server(server, state).await
    }

    async fn serve_with_server(
        self,
        server: Server,
        state: S,
    ) -> Result<(), ServerError<PgKitError>> {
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

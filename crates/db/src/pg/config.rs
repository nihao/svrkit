//! Hardened PostgreSQL pool and session configuration (100% private fields + builders).

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use svrkit_core::SecretString;
use svrkit_core::config::{
    ConfigIssues, require_non_empty, require_positive_u32, require_positive_u64,
};
use svrkit_core::runtime::EpochClock;

use crate::pg::error::PgError;
use crate::pg::schema::{MAX_PG_IDENTIFIER_LEN, PgSchema, PgSearchPath};

/// Default pool acquire timeout (`2s`).
pub const DEFAULT_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
/// Default pool idle connection timeout (`5m`).
pub const DEFAULT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Default pool maximum connection lifetime (`30m`).
pub const DEFAULT_POOL_MAX_LIFETIME: Duration = Duration::from_secs(1800);

/// Minimum clamped PG `statement_timeout` in milliseconds (never `0`).
pub const MIN_STATEMENT_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `statement_timeout` in milliseconds (`5m`).
pub const MAX_STATEMENT_TIMEOUT_MS: u64 = 300_000;

/// Minimum clamped PG `lock_timeout` in milliseconds (never `0`).
pub const MIN_LOCK_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `lock_timeout` in milliseconds (`60s`).
pub const MAX_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Minimum clamped PG `idle_in_transaction_session_timeout` in milliseconds (never `0`).
pub const MIN_IDLE_IN_TX_TIMEOUT_MS: u64 = 50;
/// Maximum clamped PG `idle_in_transaction_session_timeout` in milliseconds (`60s`).
pub const MAX_IDLE_IN_TX_TIMEOUT_MS: u64 = 60_000;

/// Default hardened PG `statement_timeout` (`30s`).
pub const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default hardened PG `lock_timeout` (`5s`).
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
/// Default hardened PG `idle_in_transaction_session_timeout` (`10s`).
pub const DEFAULT_IDLE_IN_TX_TIMEOUT: Duration = Duration::from_secs(10);

/// Clamps a duration to `[min_ms, max_ms]` milliseconds without overflow.
#[must_use]
pub fn clamp_timeout_ms(duration: Duration, min_ms: u64, max_ms: u64) -> u64 {
    let raw = u64::try_from(duration.as_millis()).unwrap_or(max_ms);
    raw.clamp(min_ms, max_ms)
}

/// Per-connection PostgreSQL session hardening parameters (100% private fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSessionConfig {
    search_path: PgSearchPath,
    statement_timeout: Option<Duration>,
    lock_timeout: Option<Duration>,
    idle_in_transaction_session_timeout: Option<Duration>,
}

impl Default for PgSessionConfig {
    fn default() -> Self {
        Self::hardened()
    }
}

impl PgSessionConfig {
    /// Hardened runtime defaults: `SET search_path = pg_catalog`, `statement_timeout = 30s`,
    /// `lock_timeout = 5s`, `idle_in_transaction_session_timeout = 10s`.
    #[must_use]
    pub const fn hardened() -> Self {
        Self {
            search_path: PgSearchPath::CatalogOnly,
            statement_timeout: Some(DEFAULT_STATEMENT_TIMEOUT),
            lock_timeout: Some(DEFAULT_LOCK_TIMEOUT),
            idle_in_transaction_session_timeout: Some(DEFAULT_IDLE_IN_TX_TIMEOUT),
        }
    }

    /// Administrative defaults: pins `SET search_path = pg_catalog` without short query timeouts.
    #[must_use]
    pub const fn admin() -> Self {
        Self {
            search_path: PgSearchPath::CatalogOnly,
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
        }
    }

    #[must_use]
    pub fn with_search_path(mut self, search_path: PgSearchPath) -> Self {
        self.search_path = search_path;
        self
    }

    #[must_use]
    pub fn with_schema_in_search_path(mut self, schema: PgSchema) -> Self {
        self.search_path = PgSearchPath::CatalogThenSchema(schema);
        self
    }

    #[must_use]
    pub const fn with_statement_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.statement_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_lock_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.lock_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn with_idle_in_transaction_session_timeout(
        mut self,
        timeout: Option<Duration>,
    ) -> Self {
        self.idle_in_transaction_session_timeout = timeout;
        self
    }

    #[must_use]
    pub const fn search_path(&self) -> &PgSearchPath {
        &self.search_path
    }

    #[must_use]
    pub const fn statement_timeout(&self) -> Option<Duration> {
        self.statement_timeout
    }

    #[must_use]
    pub const fn lock_timeout(&self) -> Option<Duration> {
        self.lock_timeout
    }

    #[must_use]
    pub const fn idle_in_transaction_session_timeout(&self) -> Option<Duration> {
        self.idle_in_transaction_session_timeout
    }

    /// Builds the deterministic `after_connect` SQL statement batch.
    #[must_use]
    pub fn build_init_sql(&self) -> String {
        let mut parts = vec![self.search_path.set_sql()];
        if let Some(timeout) = self.statement_timeout {
            let ms = clamp_timeout_ms(timeout, MIN_STATEMENT_TIMEOUT_MS, MAX_STATEMENT_TIMEOUT_MS);
            parts.push(format!("SET statement_timeout = '{ms}ms'"));
        }
        if let Some(timeout) = self.lock_timeout {
            let ms = clamp_timeout_ms(timeout, MIN_LOCK_TIMEOUT_MS, MAX_LOCK_TIMEOUT_MS);
            parts.push(format!("SET lock_timeout = '{ms}ms'"));
        }
        if let Some(timeout) = self.idle_in_transaction_session_timeout {
            let ms = clamp_timeout_ms(
                timeout,
                MIN_IDLE_IN_TX_TIMEOUT_MS,
                MAX_IDLE_IN_TX_TIMEOUT_MS,
            );
            parts.push(format!(
                "SET idle_in_transaction_session_timeout = '{ms}ms'"
            ));
        }
        let mut sql = parts.join("; ");
        sql.push(';');
        sql
    }
}

/// Hardened PostgreSQL pool configuration (100% private fields + builder).
#[derive(Debug, Clone)]
pub struct PgPoolConfig {
    max_connections: u32,
    min_connections: u32,
    acquire_timeout: Duration,
    idle_timeout: Option<Duration>,
    max_lifetime: Option<Duration>,
    test_before_acquire: bool,
    application_name: Option<String>,
    disable_statement_logging: bool,
    default_schema: PgSchema,
    session: PgSessionConfig,
    clock: EpochClock,
}

impl PgPoolConfig {
    /// Hardened runtime pool defaults: `CatalogOnly` `SET search_path = pg_catalog`,
    /// clamped timeouts, `disable_statement_logging = true`, and zero extra `after_release` RTT.
    pub fn hardened(max_connections: u32, default_schema: PgSchema) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: DEFAULT_POOL_ACQUIRE_TIMEOUT,
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: true,
            default_schema,
            session: PgSessionConfig::hardened(),
            clock: EpochClock::system(),
        }
    }

    /// Administrative pool defaults without short query timeouts.
    pub fn admin(max_connections: u32, default_schema: PgSchema) -> Self {
        Self {
            max_connections,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: Some(DEFAULT_POOL_IDLE_TIMEOUT),
            max_lifetime: Some(DEFAULT_POOL_MAX_LIFETIME),
            test_before_acquire: false,
            application_name: None,
            disable_statement_logging: false,
            default_schema,
            session: PgSessionConfig::admin(),
            clock: EpochClock::system(),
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
    pub fn with_session(mut self, session: PgSessionConfig) -> Self {
        self.session = session;
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: EpochClock) -> Self {
        self.clock = clock;
        self
    }

    #[must_use]
    pub const fn max_connections(&self) -> u32 {
        self.max_connections
    }

    #[must_use]
    pub const fn min_connections(&self) -> u32 {
        self.min_connections
    }

    #[must_use]
    pub const fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }

    #[must_use]
    pub const fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    #[must_use]
    pub const fn max_lifetime(&self) -> Option<Duration> {
        self.max_lifetime
    }

    #[must_use]
    pub const fn test_before_acquire(&self) -> bool {
        self.test_before_acquire
    }

    #[must_use]
    pub fn application_name(&self) -> Option<&str> {
        self.application_name.as_deref()
    }

    #[must_use]
    pub const fn disable_statement_logging(&self) -> bool {
        self.disable_statement_logging
    }

    #[must_use]
    pub const fn default_schema(&self) -> &PgSchema {
        &self.default_schema
    }

    #[must_use]
    pub const fn session(&self) -> &PgSessionConfig {
        &self.session
    }

    #[must_use]
    pub const fn clock(&self) -> &EpochClock {
        &self.clock
    }

    /// Validates pool bounds and `application_name`.
    pub fn validate(&self) -> Result<(), PgError> {
        if self.max_connections == 0 {
            return Err(PgError::InvalidConfig(
                "max_connections must be greater than zero".to_owned(),
            ));
        }
        if self.min_connections > self.max_connections {
            return Err(PgError::InvalidConfig(format!(
                "min_connections ({}) exceeds max_connections ({})",
                self.min_connections, self.max_connections
            )));
        }
        if self.acquire_timeout.is_zero() {
            return Err(PgError::InvalidConfig(
                "acquire_timeout must be greater than zero".to_owned(),
            ));
        }
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            return Err(PgError::InvalidConfig(
                "invalid PostgreSQL application_name".to_owned(),
            ));
        }
        Ok(())
    }
}

const fn default_max_connections() -> u32 {
    16
}

const fn default_acquire_timeout_ms() -> u64 {
    2_000
}

const fn default_true() -> bool {
    true
}

fn default_schema_name() -> String {
    "app".to_owned()
}

/// Deserializable PostgreSQL configuration slice (`Deserialize` + `.validate(&mut ConfigIssues)`).
#[derive(Clone, Deserialize)]
pub struct PgDatabaseConfig {
    url: SecretString,
    #[serde(default = "default_schema_name")]
    schema: String,
    #[serde(default = "default_true")]
    catalog_only_search_path: bool,
    #[serde(default = "default_max_connections")]
    max_connections: u32,
    #[serde(default)]
    min_connections: u32,
    #[serde(default = "default_acquire_timeout_ms")]
    acquire_timeout_ms: u64,
    #[serde(default)]
    statement_timeout_ms: Option<u64>,
    #[serde(default)]
    lock_timeout_ms: Option<u64>,
    #[serde(default)]
    idle_in_tx_timeout_ms: Option<u64>,
    #[serde(default = "default_true")]
    disable_statement_logging: bool,
    #[serde(default)]
    application_name: Option<String>,
}

impl fmt::Debug for PgDatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgDatabaseConfig")
            .field("url", &"[REDACTED]")
            .field("schema", &self.schema)
            .field("catalog_only_search_path", &self.catalog_only_search_path)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout_ms", &self.acquire_timeout_ms)
            .field("disable_statement_logging", &self.disable_statement_logging)
            .field("application_name", &self.application_name)
            .finish()
    }
}

impl PgDatabaseConfig {
    /// Creates a [`PgDatabaseConfig`] with hardened `CatalogOnly` defaults.
    #[must_use]
    pub fn new(url: impl Into<SecretString>, schema: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            schema: schema.into(),
            catalog_only_search_path: true,
            max_connections: default_max_connections(),
            min_connections: 0,
            acquire_timeout_ms: default_acquire_timeout_ms(),
            statement_timeout_ms: None,
            lock_timeout_ms: None,
            idle_in_tx_timeout_ms: None,
            disable_statement_logging: true,
            application_name: None,
        }
    }

    #[must_use]
    pub fn url(&self) -> &SecretString {
        &self.url
    }

    /// Validates all configuration invariants into `issues`.
    pub fn validate(&self, issues: &mut ConfigIssues) {
        let raw = self.url.expose_secret().trim();
        let _ = issues.record("pg.url", require_non_empty("pg", "url", raw));
        if !(raw.starts_with("postgres://") || raw.starts_with("postgresql://")) {
            issues.push(
                "pg.url",
                "PostgreSQL URL must start with `postgres://` or `postgresql://`",
            );
        }
        let _ = issues.record("pg.schema", PgSchema::parse(&self.schema));
        let _ = issues.record(
            "pg.max_connections",
            require_positive_u32("pg", "max_connections", self.max_connections),
        );
        if self.min_connections > self.max_connections {
            issues.push(
                "pg.min_connections",
                "min_connections exceeds max_connections",
            );
        }
        let _ = issues.record(
            "pg.acquire_timeout_ms",
            require_positive_u64("pg", "acquire_timeout_ms", self.acquire_timeout_ms),
        );
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            issues.push("pg.application_name", "invalid PostgreSQL application_name");
        }
    }

    /// Builds a validated [`PgPoolConfig`] from this configuration slice.
    pub fn to_pool_config(&self, clock: EpochClock) -> Result<PgPoolConfig, PgError> {
        let schema = PgSchema::parse(&self.schema)?;
        let search_path = if self.catalog_only_search_path {
            PgSearchPath::CatalogOnly
        } else {
            PgSearchPath::CatalogThenSchema(schema.clone())
        };
        let session = PgSessionConfig::hardened()
            .with_search_path(search_path)
            .with_statement_timeout(Some(
                self.statement_timeout_ms
                    .map_or(DEFAULT_STATEMENT_TIMEOUT, Duration::from_millis),
            ))
            .with_lock_timeout(Some(
                self.lock_timeout_ms
                    .map_or(DEFAULT_LOCK_TIMEOUT, Duration::from_millis),
            ))
            .with_idle_in_transaction_session_timeout(Some(
                self.idle_in_tx_timeout_ms
                    .map_or(DEFAULT_IDLE_IN_TX_TIMEOUT, Duration::from_millis),
            ));

        let mut cfg = PgPoolConfig::hardened(self.max_connections, schema)
            .with_min_connections(self.min_connections)
            .with_acquire_timeout(Duration::from_millis(self.acquire_timeout_ms))
            .with_disable_statement_logging(self.disable_statement_logging)
            .with_session(session)
            .with_clock(clock);
        if let Some(name) = &self.application_name {
            cfg = cfg.with_application_name(name.clone());
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_sql_pins_pg_catalog_and_clamps_timeouts() -> Result<(), Box<dyn std::error::Error>> {
        let strict = PgSessionConfig::admin().build_init_sql();
        assert_eq!(strict, "SET search_path = pg_catalog;");

        let app = PgSessionConfig::hardened()
            .with_schema_in_search_path(PgSchema::parse("app")?)
            .with_statement_timeout(Some(Duration::ZERO))
            .with_lock_timeout(Some(Duration::from_secs(999)));
        assert_eq!(
            app.build_init_sql(),
            "SET search_path = pg_catalog, \"app\"; SET statement_timeout = '50ms'; SET lock_timeout = '60000ms'; SET idle_in_transaction_session_timeout = '10000ms';"
        );

        let cfg = PgDatabaseConfig::new("postgres://user:topsecret@localhost/app", "app");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("topsecret"));
        assert!(dbg.contains("[REDACTED]"));
        let mut issues = ConfigIssues::new();
        cfg.validate(&mut issues);
        assert!(issues.is_empty());
        Ok(())
    }
}

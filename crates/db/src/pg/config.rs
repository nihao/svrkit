//! Hardened PostgreSQL pool and session configuration (flat dual-class `*Config` option bags).

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use svrkit_core::SecretString;
use svrkit_core::config::{
    ConfigIssues, ValidateConfig, require_non_empty, require_positive_u32, require_positive_u64,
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

/// Per-connection PostgreSQL session hardening parameters.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSessionConfig {
    /// Connection `search_path` posture (`CatalogOnly` by default).
    pub search_path: PgSearchPath,
    /// Optional per-statement timeout (clamped on connect).
    pub statement_timeout: Option<Duration>,
    /// Optional per-lock timeout (clamped on connect).
    pub lock_timeout: Option<Duration>,
    /// Optional idle-in-transaction session timeout (clamped on connect).
    pub idle_in_transaction_session_timeout: Option<Duration>,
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

/// Hardened PostgreSQL pool configuration.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PgPoolConfig {
    /// Maximum connections in the pool (must be `>= 1`).
    pub max_connections: u32,
    /// Minimum idle connections kept open (`<= max_connections`).
    pub min_connections: u32,
    /// Connection acquire timeout (must be `> 0`).
    pub acquire_timeout: Duration,
    /// Optional idle connection timeout.
    pub idle_timeout: Option<Duration>,
    /// Optional maximum connection lifetime.
    pub max_lifetime: Option<Duration>,
    /// Whether to ping connections before acquire.
    pub test_before_acquire: bool,
    /// Optional PostgreSQL `application_name` session parameter.
    pub application_name: Option<String>,
    /// Disables sqlx SQL statement debug logging (`true` by default).
    pub disable_statement_logging: bool,
    /// Default validated PostgreSQL schema for infrastructure helpers.
    pub default_schema: PgSchema,
    /// Per-connection session hardening parameters.
    pub session: PgSessionConfig,
    /// Wall-clock source used by transactions, outbox, and audit helpers.
    pub clock: EpochClock,
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self::hardened(default_max_connections(), PgSchema::default_app())
    }
}

impl PgPoolConfig {
    /// Hardened runtime pool defaults: `CatalogOnly` `SET search_path = pg_catalog`,
    /// clamped timeouts, `disable_statement_logging = true`, and zero extra `after_release` RTT.
    #[must_use]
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
    #[must_use]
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
#[non_exhaustive]
#[derive(Clone, Deserialize)]
pub struct PgDatabaseConfig {
    pub url: SecretString,
    #[serde(default = "default_schema_name")]
    pub schema: String,
    #[serde(default = "default_true")]
    pub catalog_only_search_path: bool,
    #[serde(default = "default_max_connections")]
    pub max_connections: u32,
    #[serde(default)]
    pub min_connections: u32,
    #[serde(default = "default_acquire_timeout_ms")]
    pub acquire_timeout_ms: u64,
    #[serde(default)]
    pub statement_timeout_ms: Option<u64>,
    #[serde(default)]
    pub lock_timeout_ms: Option<u64>,
    #[serde(default)]
    pub idle_in_tx_timeout_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub disable_statement_logging: bool,
    #[serde(default)]
    pub application_name: Option<String>,
}

impl Default for PgDatabaseConfig {
    fn default() -> Self {
        Self::new(SecretString::new(""), default_schema_name())
    }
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
        let mut session = PgSessionConfig::hardened();
        session.search_path = search_path;
        session.statement_timeout = Some(
            self.statement_timeout_ms
                .map_or(DEFAULT_STATEMENT_TIMEOUT, Duration::from_millis),
        );
        session.lock_timeout = Some(
            self.lock_timeout_ms
                .map_or(DEFAULT_LOCK_TIMEOUT, Duration::from_millis),
        );
        session.idle_in_transaction_session_timeout = Some(
            self.idle_in_tx_timeout_ms
                .map_or(DEFAULT_IDLE_IN_TX_TIMEOUT, Duration::from_millis),
        );

        let mut cfg = PgPoolConfig::hardened(self.max_connections, schema);
        cfg.min_connections = self.min_connections;
        cfg.acquire_timeout = Duration::from_millis(self.acquire_timeout_ms);
        cfg.disable_statement_logging = self.disable_statement_logging;
        cfg.session = session;
        cfg.clock = clock;
        cfg.application_name.clone_from(&self.application_name);
        cfg.validate()?;
        Ok(cfg)
    }
}

impl ValidateConfig for PgDatabaseConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        Self::validate(self, issues);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_sql_pins_pg_catalog_and_clamps_timeouts() -> Result<(), Box<dyn std::error::Error>> {
        let strict = PgSessionConfig::admin().build_init_sql();
        assert_eq!(strict, "SET search_path = pg_catalog;");

        let mut app = PgSessionConfig::hardened();
        app.search_path = PgSearchPath::CatalogThenSchema(PgSchema::parse("app")?);
        app.statement_timeout = Some(Duration::ZERO);
        app.lock_timeout = Some(Duration::from_secs(999));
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
        assert!(ValidateConfig::validate_all(&cfg).is_ok());
        Ok(())
    }
}

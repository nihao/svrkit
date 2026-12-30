//! Hardened PostgreSQL pool and session configuration (unified [`PgPoolConfig`]).

use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Deserializer};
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

const fn default_max_connections() -> u32 {
    16
}

const fn default_acquire_timeout() -> Duration {
    DEFAULT_POOL_ACQUIRE_TIMEOUT
}

const fn default_idle_timeout() -> Option<Duration> {
    Some(DEFAULT_POOL_IDLE_TIMEOUT)
}

const fn default_max_lifetime() -> Option<Duration> {
    Some(DEFAULT_POOL_MAX_LIFETIME)
}

const fn default_statement_timeout() -> Option<Duration> {
    Some(DEFAULT_STATEMENT_TIMEOUT)
}

const fn default_lock_timeout() -> Option<Duration> {
    Some(DEFAULT_LOCK_TIMEOUT)
}

const fn default_idle_in_tx_timeout() -> Option<Duration> {
    Some(DEFAULT_IDLE_IN_TX_TIMEOUT)
}

const fn default_true() -> bool {
    true
}

/// Clamps a duration to `[min_ms, max_ms]` milliseconds without overflow.
#[must_use]
pub fn clamp_timeout_ms(duration: Duration, min_ms: u64, max_ms: u64) -> u64 {
    let raw = u64::try_from(duration.as_millis()).unwrap_or(max_ms);
    raw.clamp(min_ms, max_ms)
}

/// Hardened PostgreSQL pool and per-connection session configuration.
///
/// Serves both programmatic construction (`PgPoolConfig::hardened` / `PgPoolConfig::admin`) and
/// TOML/JSON configuration deserialization (`Deserialize` + [`ValidateConfig`]).
#[non_exhaustive]
#[derive(Clone)]
pub struct PgPoolConfig {
    /// Optional PostgreSQL connection URL (redacted in `Debug`, populated via TOML/env or `new`).
    pub url: Option<SecretString>,
    /// Default validated PostgreSQL schema for infrastructure helpers (`"app"` by default).
    pub default_schema: PgSchema,
    /// Connection `search_path` posture (`PgSearchPath::CatalogOnly` by default).
    pub search_path: PgSearchPath,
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
    /// Optional per-statement timeout (clamped on connect).
    pub statement_timeout: Option<Duration>,
    /// Optional per-lock timeout (clamped on connect).
    pub lock_timeout: Option<Duration>,
    /// Optional idle-in-transaction session timeout (clamped on connect).
    pub idle_in_transaction_session_timeout: Option<Duration>,
    /// Optional PostgreSQL `application_name` session parameter.
    pub application_name: Option<String>,
    /// Disables sqlx SQL statement debug logging (`true` by default).
    pub disable_statement_logging: bool,
    /// Wall-clock source used by transactions, outbox, and audit helpers.
    pub clock: EpochClock,
}

impl fmt::Debug for PgPoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgPoolConfig")
            .field("url", &self.url.as_ref().map(|_| "[REDACTED]"))
            .field("default_schema", &self.default_schema)
            .field("search_path", &self.search_path)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("max_lifetime", &self.max_lifetime)
            .field("test_before_acquire", &self.test_before_acquire)
            .field("statement_timeout", &self.statement_timeout)
            .field("lock_timeout", &self.lock_timeout)
            .field(
                "idle_in_transaction_session_timeout",
                &self.idle_in_transaction_session_timeout,
            )
            .field("application_name", &self.application_name)
            .field("disable_statement_logging", &self.disable_statement_logging)
            .field("clock", &self.clock)
            .finish()
    }
}

impl Default for PgPoolConfig {
    fn default() -> Self {
        Self::hardened(default_max_connections(), PgSchema::default_app())
    }
}

impl PgPoolConfig {
    /// Creates a hardened [`PgPoolConfig`] targeting `url` and `default_schema`.
    #[must_use]
    pub fn new(url: impl Into<SecretString>, default_schema: PgSchema) -> Self {
        let mut cfg = Self::hardened(default_max_connections(), default_schema);
        cfg.url = Some(url.into());
        cfg
    }

    /// Hardened runtime pool defaults: `CatalogOnly` `SET search_path = pg_catalog`,
    /// clamped timeouts, `disable_statement_logging = true`, and zero extra `after_release` RTT.
    #[must_use]
    pub fn hardened(max_connections: u32, default_schema: PgSchema) -> Self {
        Self {
            url: None,
            default_schema,
            search_path: PgSearchPath::CatalogOnly,
            max_connections,
            min_connections: 0,
            acquire_timeout: default_acquire_timeout(),
            idle_timeout: default_idle_timeout(),
            max_lifetime: default_max_lifetime(),
            test_before_acquire: false,
            statement_timeout: default_statement_timeout(),
            lock_timeout: default_lock_timeout(),
            idle_in_transaction_session_timeout: default_idle_in_tx_timeout(),
            application_name: None,
            disable_statement_logging: true,
            clock: EpochClock::system(),
        }
    }

    /// Administrative pool defaults: pins `SET search_path = pg_catalog` without short query
    /// timeouts.
    #[must_use]
    pub fn admin(max_connections: u32, default_schema: PgSchema) -> Self {
        Self {
            url: None,
            default_schema,
            search_path: PgSearchPath::CatalogOnly,
            max_connections,
            min_connections: 0,
            acquire_timeout: Duration::from_secs(10),
            idle_timeout: default_idle_timeout(),
            max_lifetime: default_max_lifetime(),
            test_before_acquire: false,
            statement_timeout: None,
            lock_timeout: None,
            idle_in_transaction_session_timeout: None,
            application_name: None,
            disable_statement_logging: false,
            clock: EpochClock::system(),
        }
    }

    /// Builds the deterministic `after_connect` SQL statement batch pinning `search_path` and
    /// clamped session timeouts.
    #[must_use]
    pub fn build_session_init_sql(&self) -> String {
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

    /// Validates pool bounds, millisecond-resolution timeouts, and `application_name`.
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
        if self.acquire_timeout.as_millis() == 0 {
            return Err(PgError::InvalidConfig(
                "acquire_timeout must be at least 1ms".to_owned(),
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

#[derive(Deserialize)]
struct RawPgPoolConfig {
    #[serde(default)]
    url: Option<SecretString>,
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

const fn default_acquire_timeout_ms() -> u64 {
    2_000
}

fn default_schema_name() -> String {
    "app".to_owned()
}

impl<'de> Deserialize<'de> for PgPoolConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPgPoolConfig::deserialize(deserializer)?;
        let default_schema = PgSchema::parse(&raw.schema).map_err(serde::de::Error::custom)?;
        let search_path = if raw.catalog_only_search_path {
            PgSearchPath::CatalogOnly
        } else {
            PgSearchPath::CatalogThenSchema(default_schema.clone())
        };
        let mut cfg = Self::hardened(raw.max_connections, default_schema);
        cfg.url = raw.url;
        cfg.search_path = search_path;
        cfg.min_connections = raw.min_connections;
        cfg.acquire_timeout = Duration::from_millis(raw.acquire_timeout_ms);
        cfg.statement_timeout = Some(
            raw.statement_timeout_ms
                .map_or(DEFAULT_STATEMENT_TIMEOUT, Duration::from_millis),
        );
        cfg.lock_timeout = Some(
            raw.lock_timeout_ms
                .map_or(DEFAULT_LOCK_TIMEOUT, Duration::from_millis),
        );
        cfg.idle_in_transaction_session_timeout = Some(
            raw.idle_in_tx_timeout_ms
                .map_or(DEFAULT_IDLE_IN_TX_TIMEOUT, Duration::from_millis),
        );
        cfg.disable_statement_logging = raw.disable_statement_logging;
        cfg.application_name = raw.application_name;
        Ok(cfg)
    }
}

impl ValidateConfig for PgPoolConfig {
    fn validate(&self, issues: &mut ConfigIssues) {
        if let Some(url) = &self.url {
            let raw = url.expose_secret().trim();
            let _ = issues.record("pg.url", require_non_empty("pg", "url", raw));
            if !(raw.starts_with("postgres://") || raw.starts_with("postgresql://")) {
                issues.push(
                    "pg.url",
                    "PostgreSQL URL must start with `postgres://` or `postgresql://`",
                );
            }
        }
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
        let acquire_ms = u64::try_from(self.acquire_timeout.as_millis()).unwrap_or(u64::MAX);
        let _ = issues.record(
            "pg.acquire_timeout_ms",
            require_positive_u64("pg", "acquire_timeout_ms", acquire_ms),
        );
        if let Some(name) = &self.application_name
            && (name.trim().is_empty()
                || name.len() > MAX_PG_IDENTIFIER_LEN
                || name.chars().any(char::is_control))
        {
            issues.push("pg.application_name", "invalid PostgreSQL application_name");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_sql_pins_pg_catalog_and_clamps_timeouts() -> Result<(), Box<dyn std::error::Error>> {
        let strict = PgPoolConfig::admin(4, PgSchema::default_app()).build_session_init_sql();
        assert_eq!(strict, "SET search_path = pg_catalog;");

        let mut app = PgPoolConfig::hardened(8, PgSchema::parse("app")?);
        app.search_path = PgSearchPath::CatalogThenSchema(PgSchema::parse("app")?);
        app.statement_timeout = Some(Duration::ZERO);
        app.lock_timeout = Some(Duration::from_secs(999));
        assert_eq!(
            app.build_session_init_sql(),
            "SET search_path = pg_catalog, \"app\"; SET statement_timeout = '50ms'; SET lock_timeout = '60000ms'; SET idle_in_transaction_session_timeout = '10000ms';"
        );

        let cfg = PgPoolConfig::new(
            "postgres://user:topsecret@localhost/app",
            PgSchema::parse("app")?,
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("topsecret"));
        assert!(dbg.contains("[REDACTED]"));
        let mut issues = ConfigIssues::new();
        ValidateConfig::validate(&cfg, &mut issues);
        assert!(issues.is_empty());

        let parsed: PgPoolConfig = serde_json::from_str(
            r#"{"url":"postgres://u:secret@localhost/db","schema":"orders","max_connections":8,"statement_timeout_ms":15000}"#,
        )?;
        assert_eq!(parsed.default_schema.as_str(), "orders");
        assert_eq!(parsed.max_connections, 8);
        assert_eq!(parsed.statement_timeout, Some(Duration::from_secs(15)));
        assert_eq!(parsed.search_path, PgSearchPath::CatalogOnly);

        let sub_ms = PgPoolConfig {
            acquire_timeout: Duration::from_nanos(500),
            ..PgPoolConfig::default()
        };
        assert!(sub_ms.validate().is_err());
        let mut sub_issues = ConfigIssues::new();
        ValidateConfig::validate(&sub_ms, &mut sub_issues);
        assert_eq!(sub_issues.len(), 1);
        Ok(())
    }
}
